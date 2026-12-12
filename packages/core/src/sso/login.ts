// OWNER: worker K (SSO).
// OAuth 2.0 Device Authorization Grant (RFC 8628) for CLI login.

import { createHash } from 'crypto';
import { existsSync, mkdirSync, writeFileSync, readFileSync, unlinkSync } from 'fs';
import { join } from 'path';
import { homedir } from 'os';
import { discover, verifyIdToken, type IDTokenClaims } from './oidc.js';

export interface DeviceAuthResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete?: string;
  expires_in: number;
  interval?: number;
}

export interface TokenResponse {
  access_token?: string;
  token_type?: string;
  refresh_token?: string;
  expires_in?: number;
  id_token?: string;
  scope?: string;
}

export interface StoredSession {
  idToken: string;
  claims: IDTokenClaims;
  issuedAt: string;
}

function ssoDir(): string {
  return join(homedir(), '.archrig', 'sso');
}

function sessionPath(issuer: string): string {
  const hash = createHash('sha256').update(issuer).digest('hex');
  return join(ssoDir(), `${hash}.json`);
}

/** Start device authorization flow. */
export async function startDeviceAuth(
  deviceAuthEndpoint: string,
  clientId: string,
  scope: string,
  fetchImpl = fetch
): Promise<DeviceAuthResponse> {
  const body = new URLSearchParams({
    client_id: clientId,
    scope
  });

  const res = await fetchImpl(deviceAuthEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: body.toString()
  });

  if (!res.ok) {
    throw new Error(`device authorization failed: ${res.status} ${res.statusText}`);
  }

  return await res.json() as DeviceAuthResponse;
}

/** Poll the token endpoint until the user completes authorization. */
export async function pollForToken(
  tokenEndpoint: string,
  clientId: string,
  deviceCode: string,
  interval: number,
  fetchImpl = fetch,
  onRetry?: (attempt: number) => void
): Promise<TokenResponse> {
  let attempt = 0;
  let currentInterval = interval;

  while (true) {
    attempt++;
    if (onRetry) onRetry(attempt);

    await new Promise(resolve => setTimeout(resolve, currentInterval * 1000));

    const body = new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      device_code: deviceCode,
      client_id: clientId
    });

    const res = await fetchImpl(tokenEndpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: body.toString()
    });

    if (res.ok) {
      return await res.json() as TokenResponse;
    }

    // Handle error responses
    const error = await res.json() as { error?: string; error_description?: string };

    if (error.error === 'authorization_pending') {
      // Keep polling
      continue;
    }

    if (error.error === 'slow_down') {
      // Increase interval by 5 seconds
      currentInterval += 5;
      continue;
    }

    if (error.error === 'expired_token') {
      throw new Error('device code expired');
    }

    if (error.error === 'access_denied') {
      throw new Error('authorization denied by user');
    }

    throw new Error(`token request failed: ${error.error || res.statusText}`);
  }
}

/** Store SSO session securely. */
export function storeSession(issuer: string, idToken: string, claims: IDTokenClaims): void {
  const dir = ssoDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  const session: StoredSession = {
    idToken,
    claims,
    issuedAt: new Date().toISOString()
  };

  const path = sessionPath(issuer);
  writeFileSync(path, JSON.stringify(session, null, 2), { mode: 0o600 });
}

/** Load stored SSO session. */
export function loadSession(issuer: string): StoredSession | null {
  const path = sessionPath(issuer);
  if (!existsSync(path)) return null;

  try {
    return JSON.parse(readFileSync(path, 'utf-8')) as StoredSession;
  } catch {
    return null;
  }
}

/** Delete stored SSO session. */
export function deleteSession(issuer: string): void {
  const path = sessionPath(issuer);
  if (existsSync(path)) {
    unlinkSync(path);
  }
}

/** Perform device flow login and store the session. */
export async function deviceFlowLogin(opts: {
  issuer: string;
  clientId: string;
  audience: string;
  scope?: string;
  fetchImpl?: typeof fetch;
  onUserAction?: (verificationUri: string, userCode: string) => void;
  onPolling?: (attempt: number) => void;
}): Promise<StoredSession> {
  const scope = opts.scope || 'openid email profile groups';
  const fetchImpl = opts.fetchImpl || fetch;

  // Discover endpoints
  const discovery = await discover(opts.issuer, fetchImpl);

  if (!discovery.device_authorization_endpoint) {
    throw new Error('device authorization endpoint not found in discovery document');
  }

  // Start device authorization
  const deviceAuth = await startDeviceAuth(
    discovery.device_authorization_endpoint,
    opts.clientId,
    scope,
    fetchImpl
  );

  // Notify user
  if (opts.onUserAction) {
    opts.onUserAction(deviceAuth.verification_uri, deviceAuth.user_code);
  }

  // Poll for token
  const tokenResponse = await pollForToken(
    discovery.token_endpoint,
    opts.clientId,
    deviceAuth.device_code,
    deviceAuth.interval || 5,
    fetchImpl,
    opts.onPolling
  );

  if (!tokenResponse.id_token) {
    throw new Error('no id_token in token response');
  }

  // Verify ID token
  const claims = await verifyIdToken(tokenResponse.id_token, {
    issuer: opts.issuer,
    audience: opts.audience,
    jwksUri: discovery.jwks_uri,
    fetchImpl
  });

  // Store session
  storeSession(opts.issuer, tokenResponse.id_token, claims);

  return {
    idToken: tokenResponse.id_token,
    claims,
    issuedAt: new Date().toISOString()
  };
}
