import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { startControlPlane } from '../src/server/index.js';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

describe('Security headers', () => {
  let cp: Awaited<ReturnType<typeof startControlPlane>>;
  let base = '';
  const dataDir = mkdtempSync(join(tmpdir(), 'archrig-headers-'));

  beforeAll(async () => {
    cp = await startControlPlane({
      dataDir,
      port: 0,
      publicUrl: 'https://console.example.com',
      adminToken: 'test-token',
      config: { org: { name: 'test' } } as any,
    });
    base = `http://127.0.0.1:${cp.port}`;
  });

  afterAll(async () => {
    await cp.close();
    rmSync(dataDir, { recursive: true, force: true });
  });

  it('sets HSTS when public URL is https', async () => {
    const r = await fetch(`${base}/healthz`);
    expect(r.headers.get('strict-transport-security')).toContain('max-age=31536000');
    expect(r.headers.get('strict-transport-security')).toContain('includeSubDomains');
  });

  it('sets X-Content-Type-Options', async () => {
    const r = await fetch(`${base}/healthz`);
    expect(r.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('sets X-Frame-Options', async () => {
    const r = await fetch(`${base}/healthz`);
    expect(r.headers.get('x-frame-options')).toBe('DENY');
  });

  it('sets Referrer-Policy', async () => {
    const r = await fetch(`${base}/healthz`);
    expect(r.headers.get('referrer-policy')).toBe('no-referrer');
  });

  it('sets Permissions-Policy', async () => {
    const r = await fetch(`${base}/healthz`);
    expect(r.headers.get('permissions-policy')).toContain('geolocation=()');
    expect(r.headers.get('permissions-policy')).toContain('camera=()');
  });

  it('sets Cross-Origin-Opener-Policy', async () => {
    const r = await fetch(`${base}/healthz`);
    expect(r.headers.get('cross-origin-opener-policy')).toBe('same-origin');
  });

  it('sets Cache-Control no-store on API responses', async () => {
    const r = await fetch(`${base}/healthz`);
    expect(r.headers.get('cache-control')).toContain('no-store');
  });

  it('dashboard has CSP with nonce for script', async () => {
    const r = await fetch(`${base}/dashboard`);
    const csp = r.headers.get('content-security-policy') || '';
    expect(csp).toContain("script-src 'nonce-");
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("style-src 'unsafe-inline'");
    const html = await r.text();
    const nonceMatch = /script-src 'nonce-([^']+)'/.exec(csp);
    expect(nonceMatch).not.toBeNull();
    const nonce = nonceMatch![1];
    expect(html).toContain(`<script nonce="${nonce}">`);
  });
});
