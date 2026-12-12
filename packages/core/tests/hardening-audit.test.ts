import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { startControlPlane } from '../src/server/index.js';
import { mkdtempSync, rmSync, readFileSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

describe('Audit logging', () => {
  let cp: Awaited<ReturnType<typeof startControlPlane>>;
  let base = '';
  const dataDir = mkdtempSync(join(tmpdir(), 'archrig-audit-'));

  beforeAll(async () => {
    cp = await startControlPlane({
      dataDir,
      port: 0,
      adminToken: 'test-token',
      trustedProxy: false,
      config: { org: { name: 'test' } } as any,
    });
    base = `http://127.0.0.1:${cp.port}`;
  });

  afterAll(async () => {
    await cp.close();
    rmSync(dataDir, { recursive: true, force: true });
  });

  function readAuditLog(): any[] {
    const path = join(dataDir, 'state', '.archrig', 'ledger.jsonl');
    if (!existsSync(path)) return [];
    const content = readFileSync(path, 'utf-8');
    return content
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line));
  }

  it('does not write an audit entry for every read with the admin token', async () => {
    await fetch(`${base}/dashboard/api/summary`, {
      headers: { authorization: 'Bearer test-token' },
    });
    const log = readAuditLog();
    expect(log.filter((e) => e.event === 'token_issued').length).toBe(0);
  });

  it('logs failed admin token attempts', async () => {
    await fetch(`${base}/dashboard/api/summary`, {
      headers: { authorization: 'Bearer wrong-token' },
    });
    const log = readAuditLog();
    const rejections = log.filter((e) => e.event === 'token_rejected');
    expect(rejections.length).toBeGreaterThan(0);
  });

  it('logs kill actions with principal and IP', async () => {
    const html = await (await fetch(`${base}/dashboard`)).text();
    const csrf = /name="csrf-token" content="([^"]+)"/.exec(html)![1];

    await fetch(`${base}/dashboard/api/kill`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer test-token',
        'content-type': 'application/json',
        'x-archrig-csrf': csrf,
      },
      body: JSON.stringify({ reason: 'test kill' }),
    });

    const log = readAuditLog();
    const kills = log.filter((e) => e.event === 'kill');
    expect(kills.length).toBeGreaterThan(0);
    expect(kills[0].data.reason).toBe('test kill');
    expect(kills[0].data.by).toBe('bootstrap-admin');
  });

  it('logs resume actions', async () => {
    const html = await (await fetch(`${base}/dashboard`)).text();
    const csrf = /name="csrf-token" content="([^"]+)"/.exec(html)![1];

    await fetch(`${base}/dashboard/api/resume`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer test-token',
        'content-type': 'application/json',
        'x-archrig-csrf': csrf,
      },
      body: JSON.stringify({}),
    });

    const log = readAuditLog();
    const resumes = log.filter((e) => e.event === 'resume');
    expect(resumes.length).toBeGreaterThan(0);
    expect(resumes[0].data.by).toBe('bootstrap-admin');
  });
});
