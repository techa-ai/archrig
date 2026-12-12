import { describe, it, expect } from 'vitest';
import { createServer, type Server } from 'http';
import { startControlPlane } from '../src/server/index.js';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

describe('Request limits', () => {
  let cp: Awaited<ReturnType<typeof startControlPlane>>;
  let base = '';
  const dataDir = mkdtempSync(join(tmpdir(), 'archrig-limits-'));

  beforeAll(async () => {
    cp = await startControlPlane({
      dataDir,
      port: 0,
      adminToken: 'test-token',
      config: { org: { name: 'test' } } as any,
    });
    base = `http://127.0.0.1:${cp.port}`;
  });

  afterAll(async () => {
    await cp.close();
    rmSync(dataDir, { recursive: true, force: true });
  });

  it('rejects body over 1 MB', async () => {
    const largeBody = JSON.stringify({ data: 'x'.repeat(1_100_000) });
    const r = await fetch(`${base}/api/registry/test`, {
      method: 'POST',
      headers: { authorization: 'Bearer test-token', 'content-type': 'application/json' },
      body: largeBody,
    });
    expect(r.status).toBe(413);
  });

  it('rejects JSON over depth limit', async () => {
    let nested: any = { end: true };
    for (let i = 0; i < 25; i++) nested = { child: nested };
    const r = await fetch(`${base}/api/registry/test`, {
      method: 'POST',
      headers: { authorization: 'Bearer test-token', 'content-type': 'application/json' },
      body: JSON.stringify(nested),
    });
    expect(r.status).toBe(400);
  });

  it('rejects wrong content type', async () => {
    const r = await fetch(`${base}/api/registry/test`, {
      method: 'POST',
      headers: { authorization: 'Bearer test-token', 'content-type': 'text/plain' },
      body: '{}',
    });
    expect(r.status).toBe(415);
  });

  it('rejects very long URLs', async () => {
    const longPath = '/api/registry/' + 'a'.repeat(9000);
    const r = await fetch(base + longPath, { headers: { authorization: 'Bearer test-token' } });
    expect(r.status).toBe(414);
  });
});
