// AI agent register (ISM-2134/2135), task scoped authorisation (ISM-2157) and gateway rate and
// resource limits (ISM-2090/2091), tested through the real firewall, hook and gateway.
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import { createServer, Server } from 'http';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import type { MergedConfig } from '../src/types.js';
import { evaluateToolCall } from '../src/runtime/engine.js';
import { checkAgent, verifyRegister, limitsFor, scopeReasons } from '../src/identity/register.js';
import { GatewayLimiter, capOutputTokens, StreamUsage, totalTokens } from '../src/gateway/limits.js';
import { issueToken, loadSigningKey } from '../src/identity/tokens.js';
import { decideClaudeHook } from '../src/hooks/claude.js';
import { startGateway } from '../src/gateway/server.js';

const base = (extra: Partial<MergedConfig> = {}): MergedConfig => ({ org: { name: 't' }, ...extra } as MergedConfig);

describe('AI agent register', () => {
  const config = base({
    identity: { registered_only: true },
    agents: [
      { id: 'release-bot', owner: 'Platform team', purpose: 'Cut releases', tools: ['Read', 'Bash'], paths: ['src/**', 'CHANGELOG.md'], reviewed: '2026-12-01' },
      { id: 'claude-code:*', owner: 'Engineering', purpose: 'Developer assistant' },
      { id: 'old-bot', owner: 'Ops', purpose: 'Retired', expires: '2026-01-01' },
    ],
  });

  it('refuses an agent with no register entry when registered_only is set', () => {
    const v = evaluateToolCall(config, { agent: 'stranger', tool: 'Read', args: { file_path: 'src/a.ts' } });
    expect(v.action).toBe('block');
    expect(v.reasons.join()).toMatch(/not in the AI agent register/);
  });

  it('allows unregistered agents when registered_only is off', () => {
    expect(checkAgent(base({ agents: [] }), 'stranger').ok).toBe(true);
  });

  it('matches pattern entries and prefers an exact id', () => {
    expect(checkAgent(config, 'claude-code:abc123').entry?.owner).toBe('Engineering');
    expect(checkAgent(config, 'release-bot').entry?.purpose).toBe('Cut releases');
  });

  it('refuses an expired entry', () => {
    const v = evaluateToolCall(config, { agent: 'old-bot', tool: 'Read', args: {} });
    expect(v.action).toBe('block');
    expect(v.reasons.join()).toMatch(/expired/);
  });

  it('limits an agent to the tools and paths in its entry', () => {
    expect(evaluateToolCall(config, { agent: 'release-bot', tool: 'Read', args: { file_path: 'src/a.ts' } }).action).toBe('allow');
    expect(evaluateToolCall(config, { agent: 'release-bot', tool: 'Write', args: { file_path: 'src/a.ts' } }).action).toBe('block');
    expect(evaluateToolCall(config, { agent: 'release-bot', tool: 'Read', args: { file_path: 'deploy/prod.yaml' } }).action).toBe('block');
  });

  it('applies path scope to shell command arguments too', () => {
    const r = scopeReasons(config.agents![0], undefined, 'Bash', { command: 'cat deploy/prod.yaml' }, '/repo');
    expect(r.join()).toMatch(/deploy\/prod.yaml is outside/);
    expect(scopeReasons(config.agents![0], undefined, 'Bash', { command: 'cat src/a.ts' }, '/repo')).toEqual([]);
  });

  it('verify reports gaps an assessor would raise', () => {
    const findings = verifyRegister(base({
      identity: { registered_only: true },
      agents: [
        { id: 'a', owner: 'Ops', purpose: 'x', credentials: ['sk-live-abcdefghijklmnop'], reviewed: '2025-01-01' },
        { id: 'a', owner: 'Ops', purpose: 'x' },
      ],
    }), ['a', 'ghost'], new Date('2026-12-12T00:00:00Z'));
    const text = findings.map((f) => `${f.level} ${f.agent} ${f.message}`).join('\n');
    expect(text).toMatch(/error a Duplicate/);
    expect(text).toMatch(/error a A credential looks like a secret/);
    expect(text).toMatch(/warning a Last reviewed 2025-01-01/);
    expect(text).toMatch(/error ghost Seen in the ledger but not in the register/);
  });
});

describe('task scoped authorisation', () => {
  const config = base({ agents: [{ id: 'dev', owner: 'Eng', purpose: 'Coding', tools: ['Read', 'Edit', 'Bash'] }] });
  const task = { id: 'BUG-123', tools: ['Read', 'Edit'], paths: ['src/billing/**'] };

  it('allows only what both the register entry and the task allow', () => {
    const call = (tool: string, file_path: string) => evaluateToolCall(config, { agent: 'dev', tool, args: { file_path }, task }).action;
    expect(call('Read', 'src/billing/invoice.ts')).toBe('allow');
    expect(call('Read', 'src/auth/login.ts')).toBe('block'); // outside the task paths
    expect(call('Bash', 'src/billing/x.ts')).toBe('block'); // entry allows Bash, task does not
  });

  it('a task can never widen the register entry', () => {
    const wide = { id: 'T', tools: ['Read', 'Write'] };
    expect(evaluateToolCall(config, { agent: 'dev', tool: 'Write', args: {}, task: wide }).action).toBe('block');
  });
});

describe('Claude Code hook with an agent token', () => {
  let root: string;
  const saved = process.env.ARCHRIG_AGENT_TOKEN;
  const ledger = { AuditLedger: class { append() {} } as any, isKilled: () => ({ killed: false }), evaluateToolCall };
  beforeEach(() => { root = mkdtempSync(join(tmpdir(), 'archrig-hooktok-')); });
  afterEach(() => { rmSync(root, { recursive: true, force: true }); if (saved === undefined) delete process.env.ARCHRIG_AGENT_TOKEN; else process.env.ARCHRIG_AGENT_TOKEN = saved; });
  const input = (file_path: string) => ({ session_id: 's1', tool_name: 'Read', tool_input: { file_path }, cwd: root, hook_event_name: 'PreToolUse' });

  it('denies every call when the token is invalid', () => {
    process.env.ARCHRIG_AGENT_TOKEN = 'ar1.bad.token';
    const out = decideClaudeHook(input('README.md'), base(), root, ledger as any);
    expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(out.hookSpecificOutput.permissionDecisionReason).toMatch(/agent token rejected/);
  });

  it('enforces the task in a valid token', () => {
    const key = loadSigningKey(root);
    process.env.ARCHRIG_AGENT_TOKEN = issueToken(key, { agent: 'dev', task: { id: 'T1', tools: ['Read'], paths: ['docs/**'] } });
    const ok = decideClaudeHook(input('docs/guide.md'), base(), root, ledger as any).hookSpecificOutput;
    expect(ok.permissionDecisionReason).toBeUndefined();
    expect(ok.permissionDecision).toBe('allow');
    expect(decideClaudeHook(input('src/secret.ts'), base(), root, ledger as any).hookSpecificOutput.permissionDecision).toBe('deny');
    const edit = { session_id: 's1', tool_name: 'Edit', tool_input: { file_path: 'docs/guide.md' }, cwd: root, hook_event_name: 'PreToolUse' };
    expect(decideClaudeHook(edit, base(), root, ledger as any).hookSpecificOutput.permissionDecision).toBe('deny');
    const grepAll = { session_id: 's1', tool_name: 'Grep', tool_input: { pattern: 'password' }, cwd: root, hook_event_name: 'PreToolUse' };
    process.env.ARCHRIG_AGENT_TOKEN = issueToken(loadSigningKey(root), { agent: 'dev', task: { id: 'T2', tools: ['Read', 'Grep'], paths: ['docs/**'] } });
    expect(decideClaudeHook(grepAll, base(), root, ledger as any).hookSpecificOutput.permissionDecision).toBe('deny');
  });
});

describe('gateway limiter', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'archrig-limits-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('limits requests per minute per agent', () => {
    let t = Date.parse('2026-12-12T01:00:00Z');
    const l = new GatewayLimiter(join(dir, 'u.json'), () => t);
    for (let i = 0; i < 3; i++) { expect(l.begin('a', { requests_per_minute: 3 }).ok).toBe(true); l.finish('a', 0); }
    const d = l.begin('a', { requests_per_minute: 3 });
    expect(d.ok).toBe(false);
    expect(d.status).toBe(429);
    expect(l.begin('b', { requests_per_minute: 3 }).ok).toBe(true);
    t += 61_000;
    expect(l.begin('a', { requests_per_minute: 3 }).ok).toBe(true);
  });

  it('limits requests in flight', () => {
    const l = new GatewayLimiter(join(dir, 'u.json'));
    expect(l.begin('a', { max_concurrent: 1 }).ok).toBe(true);
    expect(l.begin('a', { max_concurrent: 1 }).ok).toBe(false);
    l.finish('a', 0);
    expect(l.begin('a', { max_concurrent: 1 }).ok).toBe(true);
  });

  it('keeps the daily token budget across a restart and resets at UTC midnight', () => {
    let t = Date.parse('2026-12-12T10:00:00Z');
    const path = join(dir, 'u.json');
    const l1 = new GatewayLimiter(path, () => t);
    expect(l1.begin('a', { tokens_per_day: 1000 }).ok).toBe(true);
    l1.finish('a', 1200);
    const l2 = new GatewayLimiter(path, () => t);
    expect(l2.tokensToday('a')).toBe(1200);
    const d = l2.begin('a', { tokens_per_day: 1000 });
    expect(d.ok).toBe(false);
    expect(d.retryAfterSeconds).toBe(14 * 3600);
    t = Date.parse('2026-12-13T00:00:01Z');
    expect(l2.begin('a', { tokens_per_day: 1000 }).ok).toBe(true);
  });

  it('register limits only tighten org limits', () => {
    const c = base({ gateway: { limits: { requests_per_minute: 60, tokens_per_day: 100000 } } });
    expect(limitsFor(c, { id: 'x', owner: 'o', purpose: 'p', limits: { requests_per_minute: 10, tokens_per_day: 10_000_000 } }))
      .toMatchObject({ requests_per_minute: 10, tokens_per_day: 100000 });
  });

  it('caps max_tokens', () => {
    const a: any = { max_tokens: 9000 }; capOutputTokens(a, false, 1000); expect(a.max_tokens).toBe(1000);
    const o: any = {}; capOutputTokens(o, true, 500); expect(o.max_completion_tokens).toBe(500);
    const small: any = { max_tokens: 100 }; capOutputTokens(small, false, 1000); expect(small.max_tokens).toBe(100);
  });

  it('reads token usage from Anthropic and OpenAI streams split across chunks', () => {
    const a = new StreamUsage();
    const s = 'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":20,"output_tokens":1}}}\n\nevent: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":42}}\n\n';
    a.feed(s.slice(0, 50)); a.feed(s.slice(50));
    expect(a.total()).toBe(62);
    const o = new StreamUsage();
    o.feed('data: {"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":5}}\n\ndata: [DONE]\n\n');
    expect(o.total()).toBe(12);
    expect(totalTokens({ input_tokens: 3, output_tokens: 4 })).toBe(7);
  });
});

describe('gateway enforces register and limits end to end', () => {
  let upstream: Server;
  let upstreamPort = 0;
  const seen: any[] = [];
  let root: string;

  beforeAll(async () => {
    upstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf-8'));
        seen.push(body);
        if (body.stream) {
          res.writeHead(200, { 'Content-Type': 'text/event-stream' });
          res.write('data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}\n\n');
          res.write('data: {"choices":[],"usage":{"prompt_tokens":300,"completion_tokens":300}}\n\n');
          res.end('data: [DONE]\n\n');
          return;
        }
        const out = JSON.stringify({ choices: [{ message: { role: 'assistant', content: 'ok' } }], usage: { prompt_tokens: 400, completion_tokens: 200, total_tokens: 600 } });
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(out) });
        res.end(out);
      });
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => { upstreamPort = (upstream.address() as any).port; r(); }));
  });
  afterAll(() => new Promise<void>((r) => upstream.close(() => r())));
  beforeEach(() => { root = mkdtempSync(join(tmpdir(), 'archrig-gwlim-')); mkdirSync(join(root, '.archrig'), { recursive: true }); seen.length = 0; });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  const post = async (port: number, agent: string, body: any, token?: string) => {
    const r = await fetch(`http://127.0.0.1:${port}/openai/v1/chat/completions`, {
      method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { 'x-archrig-agent-token': token } : { 'x-archrig-agent': agent }) }, body: JSON.stringify(body),
    });
    return { status: r.status, retry: r.headers.get('retry-after'), text: await r.text() };
  };

  it('refuses unregistered agents and models outside the entry, caps output, enforces rate and token budget', async () => {
    const config = base({
      identity: { registered_only: true },
      gateway: { upstreams: { openai: `http://127.0.0.1:${upstreamPort}` }, limits: { requests_per_minute: 100, max_output_tokens: 256 } },
      agents: [{ id: 'bot', owner: 'Ops', purpose: 'Summaries', models: ['gpt-test'], limits: { requests_per_minute: 3, tokens_per_day: 1000 } }],
    });
    const gw = await startGateway({ config, root, port: 0 });
    const key = loadSigningKey(root);
    const tok = (agent: string) => issueToken(key, { agent });
    try {
      const msg = { model: 'gpt-test', messages: [{ role: 'user', content: 'hello' }], max_tokens: 5000 };
      expect((await post(gw.port, 'bot', msg)).status).toBe(401); // a header name is not enough
      expect((await post(gw.port, '', msg, tok('stranger'))).status).toBe(403);
      expect((await post(gw.port, '', { ...msg, model: 'gpt-other' }, tok('bot'))).status).toBe(403);
      expect(seen).toHaveLength(0);

      expect((await post(gw.port, '', msg, tok('bot'))).status).toBe(200);
      expect(seen[0].max_tokens).toBe(256);

      // Streaming: the usage chunk reaches the client and counts against the budget (600 + 600 > 1000).
      const s = await post(gw.port, '', { ...msg, stream: true }, tok('bot'));
      expect(s.status).toBe(200);
      expect(seen[1].stream_options).toEqual({ include_usage: true });
      expect(s.text).toContain('"prompt_tokens":300');

      const over = await post(gw.port, '', msg, tok('bot'));
      expect(over.status).toBe(429);
      expect(over.text).toMatch(/Daily token budget/);
      expect(Number(over.retry)).toBeGreaterThan(0);
      expect(seen).toHaveLength(2);
    } finally {
      await gw.close();
    }
  });

  it('rate limits requests per minute', async () => {
    const config = base({
      gateway: { upstreams: { openai: `http://127.0.0.1:${upstreamPort}` }, limits: { requests_per_minute: 2 } },
    });
    const gw = await startGateway({ config, root, port: 0 });
    try {
      const msg = { model: 'm', messages: [{ role: 'user', content: 'hello' }] };
      expect((await post(gw.port, 'a', msg)).status).toBe(200);
      expect((await post(gw.port, 'a', msg)).status).toBe(200);
      const third = await post(gw.port, 'a', msg);
      expect(third.status).toBe(429);
      expect(third.retry).toBeTruthy();
      expect((await post(gw.port, 'b', msg)).status).toBe(200);
    } finally {
      await gw.close();
    }
  });
});

describe('loadConfig accepts the folder that holds archrig.yaml', () => {
  it('so approvals approve and login no longer crash with EISDIR', async () => {
    const { loadConfig } = await import('../src/policy/loader.js');
    const dir = mkdtempSync(join(tmpdir(), 'archrig-loaddir-'));
    writeFileSync(join(dir, 'archrig.yaml'), 'org:\n  name: folder\n');
    expect(loadConfig(dir).org.name).toBe('folder');
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('review fixes', () => {
  it('checks nested paths such as edits[].file_path in the task scope and forbidden paths', () => {
    const task = { id: 'T', tools: ['multiedit'], paths: ['src/billing/**'] };
    const args = { edits: [{ file_path: 'src/billing/a.ts' }, { file_path: 'secrets/key.txt' }] };
    expect(scopeReasons(undefined, task, 'multiedit', args, '/repo').join()).toMatch(/secrets\/key.txt is outside task T/);
    const v = evaluateToolCall(base({ paths: { forbidden: ['.env'] } } as any), { agent: 'a', tool: 'multiedit', args: { edits: [{ file_path: '.env' }] } });
    expect(v.action).toBe('block');
  });

  it('matches aliases without regard to case', () => {
    expect(scopeReasons(undefined, { id: 'T', tools: ['write_file'] }, 'MultiEdit', {}, '/repo')).toEqual([]);
  });

  it('the gateway ignores the agent name header when the register is strict', async () => {
    const root = mkdtempSync(join(tmpdir(), 'archrig-gwstrict-'));
    const config = base({ identity: { registered_only: true }, gateway: { upstreams: { openai: 'http://127.0.0.1:9' } }, agents: [{ id: 'bot', owner: 'o', purpose: 'p' }] });
    const gw = await startGateway({ config, root, port: 0 });
    try {
      const r = await fetch(`http://127.0.0.1:${gw.port}/openai/v1/chat/completions`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-archrig-agent': 'bot' }, body: JSON.stringify({ model: 'm', messages: [] }) });
      expect(r.status).toBe(401);
    } finally { await gw.close(); rmSync(root, { recursive: true, force: true }); }
  });
});
