// Agent identity tokens for gateway and MCP proxy authentication (AR-DEF-01, AR-DEF-02).

import { createHmac, randomBytes, timingSafeEqual } from 'crypto';
import { loadSigningKey as loadKey } from './keys.js';
import type { TaskScope } from './register.js';

export interface AgentClaims {
  agent: string;
  scopes: string[];
  /** Issued at and expiry, seconds since epoch. */
  iat: number;
  exp: number;
  /** Unique token id. */
  jti: string;
  /** Task scoped authorisation (ISM-2157): the task this token is for and its narrower permissions. */
  task?: TaskScope;
}

/** Load the HMAC signing key from ARCHRIG_SIGNING_KEY (hex) or .archrig/keys/signing.key (created 0600). */
export function loadSigningKey(root: string): Buffer {
  // This is now implemented in keys.ts and re-exported for backward compatibility
  return loadKey(root);
}

/** Base64url encode (no padding). */
function base64url(buf: Buffer): string {
  return buf.toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

/** Base64url decode. */
function base64urlDecode(str: string): Buffer {
  const padded = str + '=='.slice(0, (4 - str.length % 4) % 4);
  return Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

/** Issue a short-lived agent token. ttlMinutes is capped at 60 (AR-DEF-02). */
export function issueToken(key: Buffer, opts: { agent: string; scopes?: string[]; ttlMinutes?: number; task?: TaskScope }): string {
  const ttl = Math.min(opts.ttlMinutes || 60, 60); // Cap at 60 minutes
  const now = Math.floor(Date.now() / 1000);

  const claims: AgentClaims = {
    agent: opts.agent,
    scopes: opts.scopes || [],
    iat: now,
    exp: now + ttl * 60,
    jti: randomBytes(16).toString('hex'),
    ...(opts.task ? { task: opts.task } : {})
  };

  const claimsJson = JSON.stringify(claims);
  const claimsB64 = base64url(Buffer.from(claimsJson, 'utf-8'));

  const hmac = createHmac('sha256', key);
  hmac.update(`ar1.${claimsB64}`);
  const signature = base64url(hmac.digest());

  return `ar1.${claimsB64}.${signature}`;
}

export function verifyToken(key: Buffer, token: string): { valid: boolean; claims?: AgentClaims; error?: string } {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) {
      return { valid: false, error: 'malformed token' };
    }

    const [version, claimsB64, sigB64] = parts;
    if (version !== 'ar1') {
      return { valid: false, error: 'unknown version' };
    }

    // Verify signature with timing-safe comparison
    const hmac = createHmac('sha256', key);
    hmac.update(`${version}.${claimsB64}`);
    const expectedSig = hmac.digest();
    const actualSig = base64urlDecode(sigB64);

    if (expectedSig.length !== actualSig.length || !timingSafeEqual(expectedSig, actualSig)) {
      return { valid: false, error: 'invalid signature' };
    }

    // Parse claims
    const claimsJson = base64urlDecode(claimsB64).toString('utf-8');
    const claims = JSON.parse(claimsJson) as AgentClaims;

    // Check expiry with 30s skew
    const now = Math.floor(Date.now() / 1000);
    if (claims.exp < now - 30) {
      return { valid: false, error: 'token expired' };
    }

    return { valid: true, claims };
  } catch (err) {
    return { valid: false, error: `verification failed: ${err instanceof Error ? err.message : String(err)}` };
  }
}
