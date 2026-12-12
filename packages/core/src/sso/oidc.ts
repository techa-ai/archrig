// OWNER: worker K (SSO).
// OpenID Connect discovery and ID token verification.

import { createPublicKey, verify } from 'crypto';

export interface OIDCDiscovery {
  issuer: string;
  authorization_endpoint?: string;
  token_endpoint: string;
  jwks_uri: string;
  device_authorization_endpoint?: string;
  [key: string]: unknown;
}

export interface JWKS {
  keys: JWK[];
}

export interface JWK {
  kty: string;
  kid?: string;
  use?: string;
  alg?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
  [key: string]: unknown;
}

export interface IDTokenClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  nbf?: number;
  jti?: string;
  email?: string;
  groups?: string[];
  [key: string]: unknown;
}

interface JWKSCache {
  keys: JWK[];
  expiresAt: number;
}

const jwksCache = new Map<string, JWKSCache>();

/** Fetch OIDC discovery document from <issuer>/.well-known/openid-configuration. */
export async function discover(issuer: string, fetchImpl = fetch): Promise<OIDCDiscovery> {
  const url = `${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`;
  const res = await fetchImpl(url);
  if (!res.ok) {
    throw new Error(`OIDC discovery failed: ${res.status} ${res.statusText}`);
  }
  return await res.json() as OIDCDiscovery;
}

/** Fetch JWKS with 10 minute cache. */
async function fetchJWKS(jwksUri: string, fetchImpl = fetch): Promise<JWK[]> {
  const now = Date.now();
  const cached = jwksCache.get(jwksUri);

  if (cached && cached.expiresAt > now) {
    return cached.keys;
  }

  const res = await fetchImpl(jwksUri);
  if (!res.ok) {
    throw new Error(`JWKS fetch failed: ${res.status} ${res.statusText}`);
  }

  const jwks = await res.json() as JWKS;
  const cacheEntry: JWKSCache = {
    keys: jwks.keys,
    expiresAt: now + 10 * 60 * 1000 // 10 minutes
  };

  jwksCache.set(jwksUri, cacheEntry);
  return jwks.keys;
}

/** Base64url decode. */
function base64urlDecode(str: string): Buffer {
  const padded = str + '=='.slice(0, (4 - str.length % 4) % 4);
  return Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

/** Find matching JWK by kid and alg. */
function findKey(keys: JWK[], kid: string | undefined, alg: string): JWK | undefined {
  return keys.find(k =>
    (!kid || k.kid === kid) &&
    (k.alg === alg || (!k.alg && k.kty === 'RSA' && alg === 'RS256') || (!k.alg && k.kty === 'EC' && alg === 'ES256'))
  );
}

/** Convert JWK to Node.js KeyObject. */
function jwkToKeyObject(jwk: JWK): ReturnType<typeof createPublicKey> {
  return createPublicKey({ key: jwk as never, format: 'jwk' });
}

/** Verify RS256 or ES256 signature. */
function verifySignature(alg: string, key: ReturnType<typeof createPublicKey>, data: Buffer, sig: Buffer): boolean {
  const algMap: Record<string, string> = {
    'RS256': 'RSA-SHA256',
    'ES256': 'sha256'
  };

  const algorithm = algMap[alg];
  if (!algorithm) return false;

  return verify(algorithm, data, key, sig);
}

export interface VerifyOptions {
  issuer: string;
  audience: string;
  /** Optional JWKS URI override. */
  jwksUri?: string;
  /** Optional fetch implementation (for testing). */
  fetchImpl?: typeof fetch;
}

/**
 * Verify an OIDC ID token.
 * - Fetches JWKS and verifies signature (RS256 or ES256)
 * - Validates iss, aud, exp, nbf, iat (60s skew)
 * - Rejects alg: none and HS*
 * - Refetches JWKS once on unknown kid
 */
export async function verifyIdToken(token: string, opts: VerifyOptions): Promise<IDTokenClaims> {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('malformed JWT');
  }

  const [headerB64, payloadB64, sigB64] = parts;

  // Parse header
  const headerJson = base64urlDecode(headerB64).toString('utf-8');
  const header = JSON.parse(headerJson) as { alg?: string; kid?: string; typ?: string };

  // Check algorithm allow-list
  const alg = header.alg;
  if (!alg || !['RS256', 'ES256'].includes(alg)) {
    throw new Error(`unsupported or missing algorithm: ${alg || 'none'}`);
  }

  // Parse claims
  const payloadJson = base64urlDecode(payloadB64).toString('utf-8');
  const claims = JSON.parse(payloadJson) as IDTokenClaims;

  // Validate issuer
  if (claims.iss !== opts.issuer) {
    throw new Error(`invalid issuer: ${claims.iss}`);
  }

  // Validate audience
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(opts.audience)) {
    throw new Error(`invalid audience: ${claims.aud}`);
  }

  // Validate time claims (60s skew)
  const now = Math.floor(Date.now() / 1000);
  const skew = 60;

  if (claims.exp && claims.exp < now - skew) {
    throw new Error('token expired');
  }

  if (claims.nbf && claims.nbf > now + skew) {
    throw new Error('token not yet valid');
  }

  if (claims.iat && claims.iat > now + skew) {
    throw new Error('token issued in the future');
  }

  // Discover JWKS URI if not provided
  const jwksUri = opts.jwksUri || (await discover(opts.issuer, opts.fetchImpl)).jwks_uri;

  // Fetch JWKS and find matching key
  let keys = await fetchJWKS(jwksUri, opts.fetchImpl);
  let jwk = findKey(keys, header.kid, alg);

  // Refetch once on unknown kid
  if (!jwk && header.kid) {
    // Clear cache and refetch
    jwksCache.delete(jwksUri);
    keys = await fetchJWKS(jwksUri, opts.fetchImpl);
    jwk = findKey(keys, header.kid, alg);
  }

  if (!jwk) {
    throw new Error(`no matching key found for kid=${header.kid} alg=${alg}`);
  }

  // Verify signature
  const signedData = Buffer.from(`${headerB64}.${payloadB64}`, 'utf-8');
  const signature = base64urlDecode(sigB64);
  const publicKey = jwkToKeyObject(jwk);

  if (!verifySignature(alg, publicKey, signedData, signature)) {
    throw new Error('invalid signature');
  }

  return claims;
}
