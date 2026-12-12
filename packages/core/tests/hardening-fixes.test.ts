// Console hardening regressions: other bearer tokens still work with an admin token set,
// failed tokens lock a source out, state changes are audited, X-Forwarded-For is not spoofable.
import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import type { IncomingMessage } from 'http';
import { startControlPlane } from '../src/server/index.js';
import { getClientIp, RateLimiter, bodyLimitFor } from '../src/server/hardening.js';
import { issueToken, loadSigningKey } from '../src/identity/tokens.js';

const cps: Array<{ close: () => Promise<void> }> = [];
afterEach(async () => { while (cps.length) await cps.pop()!.close(); });

async function start() {
  const dataDir = mkdtempSync(join(tmpdir(), 'arhard-'));
  const cp = await startControlPlane({ dataDir, config: { org: { name: 't' } } as any, port: 0, adminToken: 'a'.repeat(40) });
  cps.push(cp);
  return { cp, dataDir, base: `http://127.0.0.1:${cp.port}` };
}

describe('console hardening fixes', () => {
  it('still accepts agent tokens when an admin token is configured', async () => {
    const { base, dataDir } = await start();
    const token = issueToken(loadSigningKey(join(dataDir, 'state')), { agent: 'ci-bot', scopes: ['ledger:push'], ttlMinutes: 5 });
    const r = await fetch(base + '/api/ledger/sources', { headers: { authorization: 'Bearer ' + token } });
    expect(r.status).not.toBe(401);
  });

  it('rejects a wrong token, locks the source after repeated failures and audits it', async () => {
    const { base, dataDir } = await start();
    let last = 0;
    for (let i = 0; i < 6; i++) {
      last = (await fetch(base + '/api/control/state', { headers: { authorization: 'Bearer wrong' + i } })).status;
    }
    expect(last).toBe(429);
    // Even the right token is refused while locked out.
    const ok = await fetch(base + '/api/control/state', { headers: { authorization: 'Bearer ' + 'a'.repeat(40) } });
    expect(ok.status).toBe(429);
    const ledger = readFileSync(join(dataDir, 'state', '.archrig', 'ledger.jsonl'), 'utf-8');
    expect(ledger).toContain('token_rejected');
  });

  it('records state changing requests with principal and outcome', async () => {
    const { base, dataDir } = await start();
    const r = await fetch(base + '/api/control/kill', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + 'a'.repeat(40), 'content-type': 'application/json' },
      body: JSON.stringify({ reason: 'drill' }),
    });
    await r.text();
    await new Promise((res) => setTimeout(res, 50));
    const lines = readFileSync(join(dataDir, 'state', '.archrig', 'ledger.jsonl'), 'utf-8').trim().split('\n').map((l) => JSON.parse(l));
    const audit = lines.find((l) => l.event === 'console_request');
    expect(audit?.data).toMatchObject({ method: 'POST', path: '/api/control/kill', principal: 'bootstrap-admin' });
    expect(typeof audit?.data.status).toBe('number');
  });

  it('uses the address the trusted proxy appended, never the client supplied one', () => {
    const req = { headers: { 'x-forwarded-for': '6.6.6.6, 203.0.113.9' }, socket: { remoteAddress: '127.0.0.1' } } as unknown as IncomingMessage;
    expect(getClientIp(req, true)).toBe('203.0.113.9');
    expect(getClientIp(req, false)).toBe('127.0.0.1');
  });

  it('keeps auth, general and failure limits separate', () => {
    const rl = new RateLimiter({ auth: { capacity: 1, refillRate: 0.001 } });
    expect(rl.check('1.1.1.1', true).allowed).toBe(true);
    expect(rl.check('1.1.1.1', true).allowed).toBe(false);
    expect(rl.check('1.1.1.1', false).allowed).toBe(true);
    rl.stop();
  });

  it('allows large bodies only on ledger push', () => {
    expect(bodyLimitFor('/api/ledger/push')).toBe(10_000_000);
    expect(bodyLimitFor('/api/control/kill')).toBe(1_000_000);
  });
});
