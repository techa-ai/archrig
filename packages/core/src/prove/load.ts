// Load and latency measurements for the evidence pack. OWNER: lead.
// A local fake model API stands in for OpenAI so the numbers show ArchRig's own overhead, not the model's.
import { createServer } from 'http';
import { spawn } from 'child_process';
import { startGateway } from '../gateway/server.js';
import type { MergedConfig } from '../types.js';

const pct = (xs: number[], p: number) => { const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * s.length))] ?? 0; };
const summary = (xs: number[]) => ({ n: xs.length, p50: +pct(xs, 0.5).toFixed(2), p95: +pct(xs, 0.95).toFixed(2), p99: +pct(xs, 0.99).toFixed(2), max: +Math.max(...xs).toFixed(2) });

async function fakeOpenAI() {
  const srv = createServer(async (req, res) => {
    for await (const _ of req) { /* drain */ }
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ id: 'x', object: 'chat.completion', model: 'fake', choices: [{ index: 0, finish_reason: 'stop', message: { role: 'assistant', content: 'Contact priya@example.com for the refund. Ticket 4417 is closed.' } }], usage: { prompt_tokens: 20, completion_tokens: 15, total_tokens: 35 } }));
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  return { url: `http://127.0.0.1:${(srv.address() as any).port}`, close: () => new Promise<void>((r) => srv.close(() => r())) };
}

async function fire(url: string, requests: number, concurrency: number, body: string) {
  const lat: number[] = []; let ok = 0, failed = 0, redacted = 0, next = 0;
  const t0 = performance.now();
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (next < requests) {
      next++;
      const t = performance.now();
      try {
        const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer test' }, body });
        const txt = await r.text();
        lat.push(performance.now() - t);
        if (r.ok) { ok++; if (!txt.includes('priya@example.com')) redacted++; } else failed++;
      } catch { failed++; }
    }
  }));
  const seconds = (performance.now() - t0) / 1000;
  return { ...summary(lat), ok, failed, redacted, throughputPerSec: +(ok / seconds).toFixed(1) };
}

/** Gateway overhead: same traffic sent straight to the fake API and through ArchRig. */
export async function measureGateway(root: string, config: MergedConfig, requests = 2000, concurrency = 50) {
  const up = await fakeOpenAI();
  const cfg: MergedConfig = { ...config, identity: { ...(config as any).identity, required: false }, gateway: { ...config.gateway, upstreams: { openai: up.url } } } as any;
  const gw = await startGateway({ root, config: cfg, port: 0, host: '127.0.0.1' });
  const body = JSON.stringify({ model: 'fake', messages: [{ role: 'user', content: 'Summarise ticket 4417 for jane@example.com' }] });
  try {
    await fire(`${up.url}/v1/chat/completions`, 50, 5, body); // warm up
    await fire(`http://127.0.0.1:${gw.port}/openai/v1/chat/completions`, 50, 5, body);
    const direct = await fire(`${up.url}/v1/chat/completions`, requests, concurrency, body);
    const viaArchRig = await fire(`http://127.0.0.1:${gw.port}/openai/v1/chat/completions`, requests, concurrency, body);
    return { requests, concurrency, direct, viaArchRig, addedP50ms: +(viaArchRig.p50 - direct.p50).toFixed(2), addedP95ms: +(viaArchRig.p95 - direct.p95).toFixed(2) };
  } finally { await gw.close(); await up.close(); }
}

/** Hook latency: Claude Code starts `archrig hook claude` once per tool call, so this includes process start. */
export async function measureHook(cliPath: string, cwd: string, runs = 60) {
  const events = [
    { tool_name: 'Read', tool_input: { file_path: 'src/index.ts' } },
    { tool_name: 'Bash', tool_input: { command: 'cat .env' } },
  ];
  const lat: number[] = []; const decisions: string[] = [];
  for (let i = 0; i < runs; i++) {
    const ev = { hook_event_name: 'PreToolUse', session_id: 's', cwd, ...events[i % 2] };
    const t = performance.now();
    const out = await new Promise<string>((resolve, reject) => {
      const p = spawn(process.execPath, [cliPath, 'hook', 'claude'], { cwd, stdio: ['pipe', 'pipe', 'pipe'] });
      let o = ''; p.stdout.on('data', (d) => (o += d)); p.on('error', reject); p.on('close', () => resolve(o));
      p.stdin.end(JSON.stringify(ev));
    });
    lat.push(performance.now() - t);
    decisions.push(/"deny"/.test(out) ? 'deny' : 'allow');
  }
  return { ...summary(lat), denied: decisions.filter((d) => d === 'deny').length, allowed: decisions.filter((d) => d === 'allow').length };
}
