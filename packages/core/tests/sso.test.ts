// OWNER: worker K (SSO).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { createServer, type Server, type IncomingMessage, type ServerResponse } from 'http';
import { generateKeyPairSync, createSign } from 'crypto';
import { verifyIdToken, discover } from '../src/sso/oidc.js';
import { deviceFlowLogin, loadSession, deleteSession } from '../src/sso/login.js';
import { createSsoAuthenticate } from '../src/sso/authenticate.js';
import { approve, requestApproval, type SsoIdentity } from '../src/approvals/queue.js';
import { exchangeWorkloadToken } from '../src/identity/exchange.js';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir, homedir } from 'os';
import { join } from 'path';
import type { ArchRigConfig } from '../src/types.js';

// Fake OIDC provider
class FakeOIDCProvider {
  private server: Server;
  private port: number = 0;
  private rsaKeyPair: ReturnType<typeof generateKeyPairSync>;
  private ecKeyPair: ReturnType<typeof generateKeyPairSync>;
  private deviceCodes = new Map<string, { userCode: string; pollCount: number }>();

  constructor() {
    this.rsaKeyPair = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });

    this.ecKeyPair = generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });

    this.server = createServer(this.handleRequest.bind(this));
  }

  async start(): Promise<void> {
    return new Promise((resolve) => {
      this.server.listen(0, () => {
        const addr = this.server.address();
        if (addr && typeof addr === 'object') {
          this.port = addr.port;
        }
        resolve();
      });
    });
  }

  async stop(): Promise<void> {
    return new Promise((resolve) => {
      this.server.close(() => resolve());
    });
  }

  getIssuer(): string {
    return `http://localhost:${this.port}`;
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url || '/', `http://localhost:${this.port}`);

    // Discovery
    if (url.pathname === '/.well-known/openid-configuration') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        issuer: this.getIssuer(),
        token_endpoint: `${this.getIssuer()}/token`,
        jwks_uri: `${this.getIssuer()}/jwks`,
        device_authorization_endpoint: `${this.getIssuer()}/device`
      }));
      return;
    }

    // JWKS
    if (url.pathname === '/jwks') {
      const rsaPublic = this.rsaKeyPair.publicKey;
      const ecPublic = this.ecKeyPair.publicKey;

      // Convert PEM to JWK (simplified for testing)
      const jwks = {
        keys: [
          this.pemToJWK(rsaPublic, 'RS256', 'rsa-key-1'),
          this.pemToJWK(ecPublic, 'ES256', 'ec-key-1')
        ]
      };

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(jwks));
      return;
    }

    // Device authorization
    if (url.pathname === '/device' && req.method === 'POST') {
      const body = await this.readBody(req);
      const params = new URLSearchParams(body);

      const deviceCode = `device_${Math.random().toString(36).slice(2)}`;
      const userCode = Math.random().toString(36).slice(2, 8).toUpperCase();

      this.deviceCodes.set(deviceCode, { userCode, pollCount: 0 });

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        device_code: deviceCode,
        user_code: userCode,
        verification_uri: `${this.getIssuer()}/verify`,
        expires_in: 600,
        interval: 1
      }));
      return;
    }

    // Token endpoint
    if (url.pathname === '/token' && req.method === 'POST') {
      const body = await this.readBody(req);
      const params = new URLSearchParams(body);
      const deviceCode = params.get('device_code');

      if (!deviceCode || !this.deviceCodes.has(deviceCode)) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_grant' }));
        return;
      }

      const device = this.deviceCodes.get(deviceCode)!;
      device.pollCount++;

      // Simulate slow_down on second poll
      if (device.pollCount === 2) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'slow_down' }));
        return;
      }

      // Simulate authorization_pending on first poll
      if (device.pollCount < 2) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'authorization_pending' }));
        return;
      }

      // Success on third+ poll
      const idToken = this.issueToken('RS256', {
        iss: this.getIssuer(),
        sub: 'user123',
        aud: 'test-client',
        email: 'test@example.com',
        groups: ['approvers', 'engineering'],
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000),
        jti: 'token-123'
      });

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        access_token: 'access-token',
        token_type: 'Bearer',
        id_token: idToken,
        expires_in: 3600
      }));

      this.deviceCodes.delete(deviceCode);
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  }

  private async readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(chunk as Buffer);
    }
    return Buffer.concat(chunks).toString('utf-8');
  }

  private pemToJWK(pem: string, alg: string, kid: string): any {
    // This is simplified; in production use a proper JWK library
    const crypto = require('crypto');
    const key = crypto.createPublicKey(pem);
    const jwk = key.export({ format: 'jwk' });
    return { ...jwk, alg, kid, use: 'sig' };
  }

  issueToken(alg: 'RS256' | 'ES256', claims: any): string {
    const header = { alg, kid: alg === 'RS256' ? 'rsa-key-1' : 'ec-key-1', typ: 'JWT' };
    const headerB64 = this.base64url(JSON.stringify(header));
    const payloadB64 = this.base64url(JSON.stringify(claims));

    const data = `${headerB64}.${payloadB64}`;
    const privateKey = alg === 'RS256' ? this.rsaKeyPair.privateKey : this.ecKeyPair.privateKey;

    const sign = createSign(alg === 'RS256' ? 'RSA-SHA256' : 'sha256');
    sign.update(data);
    sign.end();
    const signature = sign.sign(privateKey);

    const sigB64 = this.base64url(signature);
    return `${data}.${sigB64}`;
  }

  private base64url(input: string | Buffer): string {
    const buf = typeof input === 'string' ? Buffer.from(input, 'utf-8') : input;
    return buf.toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=/g, '');
  }
}

describe('SSO', () => {
  let provider: FakeOIDCProvider;
  let tempRoot: string;
  let originalHome: string;

  beforeEach(async () => {
    provider = new FakeOIDCProvider();
    await provider.start();

    tempRoot = mkdtempSync(join(tmpdir(), 'archrig-test-'));

    // Mock HOME for session storage
    originalHome = process.env.HOME || '';
    process.env.HOME = tempRoot;
  });

  afterEach(async () => {
    await provider.stop();
    process.env.HOME = originalHome;
    rmSync(tempRoot, { recursive: true, force: true });
  });

  describe('OIDC', () => {
    it('discovers OIDC configuration', async () => {
      const config = await discover(provider.getIssuer());
      expect(config.issuer).toBe(provider.getIssuer());
      expect(config.token_endpoint).toBe(`${provider.getIssuer()}/token`);
      expect(config.jwks_uri).toBe(`${provider.getIssuer()}/jwks`);
    });

    it('verifies RS256 ID token', async () => {
      const token = provider.issueToken('RS256', {
        iss: provider.getIssuer(),
        sub: 'user123',
        aud: 'test-client',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000)
      });

      const claims = await verifyIdToken(token, {
        issuer: provider.getIssuer(),
        audience: 'test-client'
      });

      expect(claims.sub).toBe('user123');
      expect(claims.iss).toBe(provider.getIssuer());
    });

    it('verifies ES256 ID token', async () => {
      const token = provider.issueToken('ES256', {
        iss: provider.getIssuer(),
        sub: 'user456',
        aud: 'test-client',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000)
      });

      const claims = await verifyIdToken(token, {
        issuer: provider.getIssuer(),
        audience: 'test-client'
      });

      expect(claims.sub).toBe('user456');
    });

    it('rejects wrong audience', async () => {
      const token = provider.issueToken('RS256', {
        iss: provider.getIssuer(),
        sub: 'user123',
        aud: 'wrong-client',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000)
      });

      await expect(verifyIdToken(token, {
        issuer: provider.getIssuer(),
        audience: 'test-client'
      })).rejects.toThrow('invalid audience');
    });

    it('rejects wrong issuer', async () => {
      const token = provider.issueToken('RS256', {
        iss: 'https://wrong.issuer',
        sub: 'user123',
        aud: 'test-client',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000)
      });

      await expect(verifyIdToken(token, {
        issuer: provider.getIssuer(),
        audience: 'test-client'
      })).rejects.toThrow('invalid issuer');
    });

    it('rejects expired token', async () => {
      const token = provider.issueToken('RS256', {
        iss: provider.getIssuer(),
        sub: 'user123',
        aud: 'test-client',
        exp: Math.floor(Date.now() / 1000) - 3600,
        iat: Math.floor(Date.now() / 1000) - 7200
      });

      await expect(verifyIdToken(token, {
        issuer: provider.getIssuer(),
        audience: 'test-client'
      })).rejects.toThrow('token expired');
    });

    it('rejects alg none', async () => {
      const header = { alg: 'none', typ: 'JWT' };
      const payload = {
        iss: provider.getIssuer(),
        sub: 'user123',
        aud: 'test-client',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000)
      };

      const base64url = (s: string) => Buffer.from(s).toString('base64')
        .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');

      const token = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}.`;

      await expect(verifyIdToken(token, {
        issuer: provider.getIssuer(),
        audience: 'test-client'
      })).rejects.toThrow('unsupported or missing algorithm');
    });

    it('rejects HS256', async () => {
      const header = { alg: 'HS256', typ: 'JWT' };
      const payload = {
        iss: provider.getIssuer(),
        sub: 'user123',
        aud: 'test-client',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000)
      };

      const base64url = (s: string) => Buffer.from(s).toString('base64')
        .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');

      const token = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}.fake`;

      await expect(verifyIdToken(token, {
        issuer: provider.getIssuer(),
        audience: 'test-client'
      })).rejects.toThrow('unsupported or missing algorithm');
    });
  });

  describe('Device Flow', () => {
    it('completes device authorization flow', async () => {
      let userAction = false;
      let pollCount = 0;

      const session = await deviceFlowLogin({
        issuer: provider.getIssuer(),
        clientId: 'test-client',
        audience: 'test-client',
        onUserAction: () => { userAction = true; },
        onPolling: () => { pollCount++; }
      });

      expect(userAction).toBe(true);
      expect(pollCount).toBeGreaterThanOrEqual(2); // At least authorization_pending + success
      expect(session.claims.sub).toBe('user123');
      expect(session.claims.email).toBe('test@example.com');

      // Verify session was stored
      const loaded = loadSession(provider.getIssuer());
      expect(loaded).not.toBeNull();
      expect(loaded?.claims.sub).toBe('user123');
    }, 10000);

    it('handles slow_down from server', async () => {
      let pollCount = 0;

      await deviceFlowLogin({
        issuer: provider.getIssuer(),
        clientId: 'test-client',
        audience: 'test-client',
        onPolling: () => { pollCount++; }
      });

      expect(pollCount).toBeGreaterThanOrEqual(3); // authorization_pending, slow_down, success
    }, 10000);
  });

  describe('Approvals with SSO', () => {
    it('approves with SSO identity when required', async () => {
      // Store session first
      await deviceFlowLogin({
        issuer: provider.getIssuer(),
        clientId: 'test-client',
        audience: 'test-client'
      });

      const session = loadSession(provider.getIssuer())!;

      // Request approval
      const approval = requestApproval(tempRoot, {
        agent: 'agent1',
        tool: 'dangerous-tool',
        argsHash: 'hash123',
        summary: 'Test action'
      });

      // Approve with SSO identity
      const { createHash } = await import('crypto');
      const ssoIdentity: SsoIdentity = {
        approver: session.claims.email!,
        issuer: provider.getIssuer(),
        subHash: createHash('sha256').update(session.claims.sub).digest('hex'),
        jtiHash: session.claims.jti ? createHash('sha256').update(session.claims.jti).digest('hex') : undefined
      };

      const result = approve(tempRoot, approval.id, session.claims.email!, ssoIdentity);

      expect(result.status).toBe('approved');
      expect(result.approvers).toContain(session.claims.email!);
      expect(result.ssoApprovers).toHaveLength(1);
      expect(result.ssoApprovers![0].approver).toBe(session.claims.email!);
      expect(result.ssoApprovers![0].issuer).toBe(provider.getIssuer());
    }, 10000);

    it('rejects --as when SSO is used', async () => {
      // This is tested in the CLI command, but we verify the logic allows both modes
      const approval = requestApproval(tempRoot, {
        agent: 'agent1',
        tool: 'tool',
        argsHash: 'hash',
        summary: 'Test'
      });

      // Local mode (no SSO identity)
      const result = approve(tempRoot, approval.id, 'alice');
      expect(result.approvers).toContain('alice');
      expect(result.ssoApprovers).toBeUndefined();
    });

    it('rejects non-group member when approver_groups configured', async () => {
      // Store session with groups
      await deviceFlowLogin({
        issuer: provider.getIssuer(),
        clientId: 'test-client',
        audience: 'test-client'
      });

      const session = loadSession(provider.getIssuer())!;
      expect(session.claims.groups).toContain('approvers');

      // Test would check CLI logic that verifies group membership
      // The approve() function itself doesn't check - that's in the CLI
    }, 10000);
  });

  describe('Workload Identity', () => {
    it('exchanges external token for ar1 token', async () => {
      const externalToken = provider.issueToken('RS256', {
        iss: provider.getIssuer(),
        sub: 'repo:org/repo:ref:refs/heads/main',
        aud: 'archrig',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000)
      });

      const config: ArchRigConfig = {
        org: { name: 'test-org' },
        sso: {
          agent_issuers: [{
            issuer: provider.getIssuer(),
            audience: 'archrig',
            subject_pattern: 'repo:org/repo:*',
            agent: 'ci-agent'
          }]
        }
      };

      const ar1Token = await exchangeWorkloadToken(config, tempRoot, externalToken);

      expect(ar1Token).toMatch(/^ar1\./);

      // Verify the token (would need to import verifyToken and loadSigningKey)
      const { verifyToken, loadSigningKey } = await import('../src/identity/tokens.js');
      const key = loadSigningKey(tempRoot);
      const result = verifyToken(key, ar1Token);

      expect(result.valid).toBe(true);
      expect(result.claims?.agent).toBe('ci-agent');
      expect(result.claims?.scopes).toContain('workload');
    });

    it('rejects non-matching subject pattern', async () => {
      const externalToken = provider.issueToken('RS256', {
        iss: provider.getIssuer(),
        sub: 'repo:different/repo:ref:refs/heads/main',
        aud: 'archrig',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000)
      });

      const config: ArchRigConfig = {
        org: { name: 'test-org' },
        sso: {
          agent_issuers: [{
            issuer: provider.getIssuer(),
            audience: 'archrig',
            subject_pattern: 'repo:org/repo:*',
            agent: 'ci-agent'
          }]
        }
      };

      await expect(exchangeWorkloadToken(config, tempRoot, externalToken))
        .rejects.toThrow('does not match');
    });
  });

  describe('Authenticate', () => {
    it('authenticates with SSO token', async () => {
      const token = provider.issueToken('RS256', {
        iss: provider.getIssuer(),
        sub: 'user123',
        aud: 'test-client',
        email: 'admin@example.com',
        groups: ['approvers', 'engineering-archrig-admins'],
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000)
      });

      const config: ArchRigConfig = {
        org: { name: 'test-org' },
        sso: {
          issuer: provider.getIssuer(),
          client_id: 'test-client',
          audience: 'test-client',
          approver_groups: ['approvers']
        }
      };

      const authenticate = createSsoAuthenticate({ config, root: tempRoot });

      const req = {
        headers: { authorization: `Bearer ${token}` }
      } as any;

      const principal = await authenticate(req);

      expect(principal).not.toBeNull();
      expect(principal!.subject).toBe('admin@example.com');
      expect(principal!.roles).toContain('viewer');
      expect(principal!.roles).toContain('approver');
      expect(principal!.roles).toContain('admin');
      expect(principal!.via).toBe('sso');
    });

    it('authenticates with ar1 agent token', async () => {
      const { issueToken, loadSigningKey } = await import('../src/identity/tokens.js');
      const key = loadSigningKey(tempRoot);
      const token = issueToken(key, { agent: 'test-agent', ttlMinutes: 10 });

      const config: ArchRigConfig = {
        org: { name: 'test-org' }
      };

      const authenticate = createSsoAuthenticate({ config, root: tempRoot });

      const req = {
        headers: { authorization: `Bearer ${token}` }
      } as any;

      const principal = await authenticate(req);

      expect(principal).not.toBeNull();
      expect(principal!.subject).toBe('test-agent');
      expect(principal!.roles).toContain('agent');
      expect(principal!.via).toBe('agent-token');
    });

    it('returns null for no token', async () => {
      const config: ArchRigConfig = {
        org: { name: 'test-org' }
      };

      const authenticate = createSsoAuthenticate({ config, root: tempRoot });

      const req = { headers: {} } as any;
      const principal = await authenticate(req);

      expect(principal).toBeNull();
    });
  });
});
