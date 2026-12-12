import { describe, it, expect, afterEach } from 'vitest';
import { startControlPlane } from '../src/server/index.js';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

describe('Demo mode safety', () => {
  let cp: Awaited<ReturnType<typeof startControlPlane>> | undefined;
  let dataDir: string;

  afterEach(async () => {
    if (cp) await cp.close();
    if (dataDir) rmSync(dataDir, { recursive: true, force: true });
  });

  it('refuses to start with admin token and demo flag', async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'archrig-demo-'));
    await expect(
      startControlPlane({
        dataDir,
        port: 0,
        demo: true,
        adminToken: 'secret-token',
        config: { org: { name: 'test' } } as any,
      })
    ).rejects.toThrow(/demo mode cannot be enabled/i);
  });

  it('refuses to start with SSO and demo flag', async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'archrig-demo-'));
    await expect(
      startControlPlane({
        dataDir,
        port: 0,
        demo: true,
        config: {
          org: { name: 'test' },
          sso: { issuer: 'https://login.example.com', client_id: 'test' },
        } as any,
      })
    ).rejects.toThrow(/demo mode cannot be enabled/i);
  });

  it('allows demo mode without credentials', async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'archrig-demo-'));
    cp = await startControlPlane({
      dataDir,
      port: 0,
      demo: true,
      config: { org: { name: 'test' } } as any,
    });
    expect(cp.port).toBeGreaterThan(0);
  });

  it('demo mode allows unauthenticated access', async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'archrig-demo-'));
    cp = await startControlPlane({
      dataDir,
      port: 0,
      demo: true,
      config: { org: { name: 'test' } } as any,
    });
    const base = `http://127.0.0.1:${cp.port}`;
    const r = await fetch(`${base}/api/control/state?source=test`);
    expect(r.status).toBe(200);
  });

  it('non-demo mode requires authentication', async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'archrig-nodemo-'));
    cp = await startControlPlane({
      dataDir,
      port: 0,
      adminToken: 'token',
      config: { org: { name: 'test' } } as any,
    });
    const base = `http://127.0.0.1:${cp.port}`;
    const r = await fetch(`${base}/api/control/state?source=test`);
    expect(r.status).toBe(401);
  });
});
