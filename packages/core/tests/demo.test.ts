import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, rmSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { startControlPlane } from '../src/server/index.js';
import { consoleView } from '../src/control/server.js';

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
function events(dataDir: string, team: string) {
  return readFileSync(join(dataDir, 'demo-repos', team, '.archrig', 'ledger.jsonl'), 'utf-8').trim().split('\n').map((l) => JSON.parse(l));
}

describe.sequential('public demo console', () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'archrig-demo-'));
  let cp: Awaited<ReturnType<typeof startControlPlane>>;
  let base = '';
  afterAll(async () => { await cp?.close(); rmSync(dataDir, { recursive: true, force: true }); });

  it('generates real decisions for three teams and asks for approvals', async () => {
    cp = await startControlPlane({ dataDir, port: 0, demo: true, demoIntervalMs: 400, config: { org: { name: 'Demo' } } as any });
    base = `http://127.0.0.1:${cp.port}`;
    await wait(2500);
    const s = await (await fetch(`${base}/dashboard/api/summary`)).json();
    expect(s.teams.map((t: any) => t.source).sort()).toEqual(['data-science', 'payments', 'platform']);
    const view = consoleView(dataDir);
    expect(view.approvals.filter((a) => a.status === 'pending').length).toBe(3);
    const decisions = events(dataDir, 'payments').map((e) => e.data?.decision ?? e.payload?.decision).filter(Boolean);
    expect(decisions).toContain('allow');
    expect(decisions).toContain('deny');
  });

  it('a visitor approval lets the agent run the action once', async () => {
    const p = consoleView(dataDir).approvals.find((a) => a.source === 'payments' && a.status === 'pending')!;
    expect((await fetch(`${base}/api/control/approvals/payments/${p.id}/approve`, { method: 'POST' })).status).toBe(200);
    await wait(2500);
    const ran = events(dataDir, 'payments').filter((e) => (e.data ?? e.payload)?.approval === p.id);
    expect(ran).toHaveLength(1);
  });

  it('a visitor stop makes the team agents get denied', async () => {
    const r = await fetch(`${base}/api/control/kill`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ scope: 'source', source: 'platform', reason: 'demo stop' }) });
    expect(r.status).toBe(200);
    const before = events(dataDir, 'platform').length;
    await wait(2000);
    const after = events(dataDir, 'platform').slice(before).map((e) => e.data ?? e.payload).filter((d) => d?.decision);
    expect(after.length).toBeGreaterThan(0);
    expect(after.every((d) => d.decision === 'deny')).toBe(true);
  });

  it('visitors cannot publish policy or push ledgers', async () => {
    expect((await fetch(`${base}/api/registry/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status).toBe(403);
    const push = await fetch(`${base}/api/ledger/payments/entries`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect([401, 403, 404]).toContain(push.status);
  });

  it('without demo mode the console still requires sign in', async () => {
    const d2 = mkdtempSync(join(tmpdir(), 'archrig-nodemo-'));
    const cp2 = await startControlPlane({ dataDir: d2, port: 0, adminToken: 'x', config: { org: { name: 'T' } } as any });
    expect((await fetch(`http://127.0.0.1:${cp2.port}/api/control/state?source=a`)).status).toBe(401);
    await cp2.close(); rmSync(d2, { recursive: true, force: true });
  });
});
