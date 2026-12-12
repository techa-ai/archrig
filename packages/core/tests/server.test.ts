import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createServer, type Server } from 'http';
import { generateKeyPairSync, createSign, createHash } from 'crypto';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { startControlPlane } from '../src/server/index.js';
import { pushLedger } from '../src/ledger/central.js';
import { AuditLedger } from '../src/ledger/index.js';

const b64url = (b: Buffer | string) => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

describe('control plane', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...(publicKey.export({ format: 'jwk' }) as object), kid: 'k1', alg: 'RS256', use: 'sig' };
  let idp: Server; let issuer = '';
  let lastAuth: URLSearchParams | undefined;
  let tokenBody: URLSearchParams | undefined;
  let groups = ['eng', 'approvers'];
  let cp: Awaited<ReturnType<typeof startControlPlane>>; let base = '';
  const dataDir = mkdtempSync(join(tmpdir(), 'archrig-cp-'));

  function idToken(nonce: string) {
    const now = Math.floor(Date.now() / 1000);
    const head = b64url(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' }));
    const body = b64url(JSON.stringify({ iss: issuer, aud: 'archrig-console', sub: 'u1', email: 'priya@acme.example', groups, nonce, iat: now, exp: now + 600 }));
    const sig = createSign('RSA-SHA256').update(`${head}.${body}`).sign(privateKey);
    return `${head}.${body}.${b64url(sig)}`;
  }

  beforeAll(async () => {
    idp = createServer(async (req, res) => {
      const url = new URL(req.url || '/', issuer);
      if (url.pathname === '/.well-known/openid-configuration') {
        res.end(JSON.stringify({ issuer, authorization_endpoint: issuer + '/authorize', token_endpoint: issuer + '/token', jwks_uri: issuer + '/jwks' }));
      } else if (url.pathname === '/jwks') {
        res.end(JSON.stringify({ keys: [jwk] }));
      } else if (url.pathname === '/token') {
        let raw = ''; for await (const c of req) raw += c;
        tokenBody = new URLSearchParams(raw);
        const verifier = tokenBody.get('code_verifier') || '';
        // PKCE: the challenge sent at /authorize must match the verifier.
        if (b64url(createHash('sha256').update(verifier).digest()) !== lastAuth?.get('code_challenge') || tokenBody.get('code') !== 'good-code') {
          res.statusCode = 400; res.end('{"error":"invalid_grant"}'); return;
        }
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ id_token: idToken(lastAuth!.get('nonce')!) }));
      } else { res.statusCode = 404; res.end(); }
    });
    await new Promise<void>((r) => idp.listen(0, '127.0.0.1', () => r()));
    issuer = `http://127.0.0.1:${(idp.address() as any).port}`;
    cp = await startControlPlane({
      dataDir, port: 0, publicUrl: 'https://console.example', adminToken: 'boot-token-123',
      config: { org: { name: 'acme' }, sso: { issuer, client_id: 'archrig-console', approver_groups: ['approvers'] } } as any,
    });
    base = `http://127.0.0.1:${cp.port}`;
  });

  afterAll(async () => {
    await cp.close();
    await new Promise<void>((r) => idp.close(() => r()));
    rmSync(dataDir, { recursive: true, force: true });
  });

  it('serves health and security headers', async () => {
    const r = await fetch(base + '/healthz');
    expect(r.status).toBe(200);
    expect(r.headers.get('x-frame-options')).toBe('DENY');
  });

  it('rejects data without credentials and accepts the bootstrap token', async () => {
    expect((await fetch(base + '/dashboard/api/summary')).status).toBe(401);
    expect((await fetch(base + '/dashboard/api/summary', { headers: { authorization: 'Bearer wrong' } })).status).toBe(401);
    expect((await fetch(base + '/dashboard/api/summary', { headers: { authorization: 'Bearer boot-token-123' } })).status).toBe(200);
    expect((await fetch(base + '/api/ledger/sources', { headers: { authorization: 'Bearer boot-token-123' } })).status).toBe(200);
  });

  it('signs a browser in with authorization code and PKCE', async () => {
    const login = await fetch(base + '/auth/login', { redirect: 'manual' });
    expect(login.status).toBe(302);
    const loc = new URL(login.headers.get('location')!);
    lastAuth = loc.searchParams;
    expect(loc.searchParams.get('code_challenge_method')).toBe('S256');
    expect(loc.searchParams.get('redirect_uri')).toBe('https://console.example/auth/callback');

    const cb = await fetch(`${base}/auth/callback?code=good-code&state=${loc.searchParams.get('state')}`, { redirect: 'manual' });
    expect(cb.status).toBe(302);
    const cookie = cb.headers.get('set-cookie')!;
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/Secure/);
    const sid = cookie.split(';')[0];

    const summary = await fetch(base + '/dashboard/api/summary', { headers: { cookie: sid } });
    expect(summary.status).toBe(200);

    // The state is single use.
    const replay = await fetch(`${base}/auth/callback?code=good-code&state=${loc.searchParams.get('state')}`, { redirect: 'manual' });
    expect(replay.status).toBe(400);

    // Logout ends the session.
    await fetch(base + '/auth/logout', { headers: { cookie: sid }, redirect: 'manual' });
    expect((await fetch(base + '/dashboard/api/summary', { headers: { cookie: sid } })).status).toBe(401);
  });

  it('tells the dashboard that company sign in is available', async () => {
    const html = await (await fetch(base + '/dashboard')).text();
    expect(html).toContain('<meta name="archrig-sso" content="1">');
    expect(html).toContain('id="key-form"');
  });

  it('shows team ledgers pushed to the console', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'archrig-team-'));
    const lp = join(repo, '.archrig', 'ledger.jsonl');
    const l = new AuditLedger(lp);
    l.append('tool_decision', { agent: 'sales-bot', tool: 'send_email', action: 'block' });
    l.append('tool_decision', { agent: 'sales-bot', tool: 'read_page', action: 'allow' });
    await pushLedger({ ledgerPath: lp, central: { url: base, source: 'payments' } }, repo, { token: 'boot-token-123' });
    const r = await fetch(base + '/dashboard/api/summary', { headers: { authorization: 'Bearer boot-token-123' } });
    const data = await r.json() as any;
    expect(data.teams).toEqual([expect.objectContaining({ source: 'payments', count: 2, forks: 0 })]);
    expect(data.teams[0].path).toBeUndefined();
    expect(data.stats.agents['sales-bot'].events).toBe(2);
    const paymentEvents = data.events.filter((e: any) => e.source === 'payments');
    expect(paymentEvents.length).toBeGreaterThan(0);
    expect(paymentEvents[0]).toMatchObject({ source: 'payments', agent: 'sales-bot' });
    rmSync(repo, { recursive: true, force: true });
  });

  it('refuses a callback with a wrong code', async () => {
    const login = await fetch(base + '/auth/login', { redirect: 'manual' });
    lastAuth = new URL(login.headers.get('location')!).searchParams;
    const cb = await fetch(`${base}/auth/callback?code=bad&state=${lastAuth.get('state')}`, { redirect: 'manual' });
    expect(cb.status).toBe(401);
    expect(cb.headers.get('set-cookie')).toBeNull();
  });

  it('a non-approver session cannot approve', async () => {
    groups = ['eng'];
    const login = await fetch(base + '/auth/login', { redirect: 'manual' });
    lastAuth = new URL(login.headers.get('location')!).searchParams;
    const cb = await fetch(`${base}/auth/callback?code=good-code&state=${lastAuth.get('state')}`, { redirect: 'manual' });
    const sid = cb.headers.get('set-cookie')!.split(';')[0];
    const html = await (await fetch(base + '/dashboard')).text();
    const csrf = /name="csrf-token" content="([^"]+)"/.exec(html)![1];
    const r = await fetch(base + '/dashboard/api/approvals/abc/approve', { method: 'POST', headers: { cookie: sid, 'x-archrig-csrf': csrf } });
    expect(r.status).toBe(403);
    groups = ['eng', 'approvers'];
  });
});
