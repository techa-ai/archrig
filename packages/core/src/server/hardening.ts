// Server hardening: rate limiting, audit logging, lockouts, and limits for government self-hosting.

import { createHash } from 'crypto';
import type { IncomingMessage, ServerResponse } from 'http';
import type { Principal } from '../runtime/contracts.js';
import { sendJson, EVENTS } from '../runtime/contracts.js';
import { AuditLedger } from '../ledger/index.js';
import { join } from 'path';

interface RateLimitConfig {
  capacity: number;
  refillRate: number;
  lockoutThreshold: number;
  lockoutDurationMs: number;
}

interface TokenBucket {
  tokens: number;
  lastRefill: number;
  failedAttempts: number;
  lockedUntil?: number;
}

export interface HardeningOptions {
  dataDir: string;
  ledger: AuditLedger;
  trustedProxy?: boolean;
  limits?: {
    general?: Partial<RateLimitConfig>;
    auth?: Partial<RateLimitConfig>;
  };
}

const DEFAULT_GENERAL_LIMIT: RateLimitConfig = {
  capacity: 100,
  refillRate: 20,
  lockoutThreshold: 10,
  lockoutDurationMs: 60000,
};

const DEFAULT_AUTH_LIMIT: RateLimitConfig = {
  capacity: 20,
  refillRate: 4,
  lockoutThreshold: 5,
  lockoutDurationMs: 300000,
};

export class RateLimiter {
  private buckets = new Map<string, TokenBucket>();
  private generalConfig: RateLimitConfig;
  private authConfig: RateLimitConfig;
  private cleanupInterval: NodeJS.Timeout;

  constructor(opts: { general?: Partial<RateLimitConfig>; auth?: Partial<RateLimitConfig> } = {}) {
    this.generalConfig = { ...DEFAULT_GENERAL_LIMIT, ...opts.general };
    this.authConfig = { ...DEFAULT_AUTH_LIMIT, ...opts.auth };
    this.cleanupInterval = setInterval(() => this.cleanup(), 60000);
  }

  stop(): void {
    clearInterval(this.cleanupInterval);
  }

  private cleanup(): void {
    const now = Date.now();
    for (const [key, bucket] of this.buckets.entries()) {
      if (now - bucket.lastRefill > 600000 && !bucket.lockedUntil) {
        this.buckets.delete(key);
      }
    }
  }

  private getBucket(key: string, config: RateLimitConfig): TokenBucket {
    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = { tokens: config.capacity, lastRefill: Date.now(), failedAttempts: 0 };
      this.buckets.set(key, bucket);
    }
    return bucket;
  }

  private refill(bucket: TokenBucket, config: RateLimitConfig): void {
    const now = Date.now();
    const elapsed = now - bucket.lastRefill;
    const refillAmount = (elapsed / 1000) * config.refillRate;
    bucket.tokens = Math.min(config.capacity, bucket.tokens + refillAmount);
    bucket.lastRefill = now;
  }

  check(ip: string, isAuth: boolean): { allowed: boolean; retryAfter?: number } {
    const locked = this.lockedFor(ip);
    if (locked) return { allowed: false, retryAfter: locked };
    const config = isAuth ? this.authConfig : this.generalConfig;
    const bucket = this.getBucket((isAuth ? 'auth:' : 'gen:') + ip, config);
    const now = Date.now();

    if (bucket.lockedUntil) {
      if (now < bucket.lockedUntil) {
        return { allowed: false, retryAfter: Math.ceil((bucket.lockedUntil - now) / 1000) };
      }
      delete bucket.lockedUntil;
      bucket.failedAttempts = 0;
      bucket.tokens = config.capacity;
    }

    this.refill(bucket, config);

    if (bucket.tokens < 1) {
      const retryAfter = Math.ceil((1 - bucket.tokens) / config.refillRate);
      return { allowed: false, retryAfter };
    }

    bucket.tokens -= 1;
    return { allowed: true };
  }

  /** Count a failed credential check. After lockoutThreshold failures the source is locked out. */
  recordFailure(ip: string): boolean {
    const config = this.authConfig;
    const bucket = this.getBucket('fail:' + ip, config);
    bucket.lastRefill = Date.now();
    bucket.failedAttempts += 1;
    if (bucket.failedAttempts >= config.lockoutThreshold && !bucket.lockedUntil) {
      bucket.lockedUntil = Date.now() + config.lockoutDurationMs;
      return true;
    }
    return false;
  }

  /** Seconds left on a lockout for this source, or 0. */
  lockedFor(ip: string): number {
    const bucket = this.buckets.get('fail:' + ip);
    if (!bucket?.lockedUntil) return 0;
    const left = bucket.lockedUntil - Date.now();
    if (left <= 0) {
      this.buckets.delete('fail:' + ip);
      return 0;
    }
    return Math.ceil(left / 1000);
  }
}

export function getClientIp(req: IncomingMessage, trustedProxy: boolean): string {
  // Behind one trusted reverse proxy, the address the proxy appended (the last entry) is the
  // client. Earlier entries come from the client and can be forged, so they are never used.
  if (trustedProxy) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string') {
      const parts = xff.split(',').map((p) => p.trim()).filter(Boolean);
      const last = parts[parts.length - 1];
      if (last) return last;
    }
  }
  return req.socket.remoteAddress || 'unknown';
}

export function checkRateLimit(
  req: IncomingMessage,
  res: ServerResponse,
  limiter: RateLimiter,
  trustedProxy: boolean,
  isAuth: boolean
): boolean {
  const ip = getClientIp(req, trustedProxy);
  const result = limiter.check(ip, isAuth);

  if (!result.allowed) {
    if (result.retryAfter) {
      res.setHeader('retry-after', String(result.retryAfter));
    }
    sendJson(res, 429, { error: 'too many requests' });
    return false;
  }

  return true;
}

export function auditStateChange(
  ledger: AuditLedger,
  event: string,
  req: IncomingMessage,
  principal: Principal | null,
  data: Record<string, unknown>,
  trustedProxy: boolean,
  outcome: 'success' | 'denied' | 'failed'
): void {
  const ip = getClientIp(req, trustedProxy);
  ledger.append(event as any, {
    ...data,
    principal: principal?.subject,
    ip,
    outcome,
  });
}

/** Body limit per path: ledger pushes carry a whole ledger, everything else is small. */
export function bodyLimitFor(pathname: string): number {
  return pathname.startsWith('/api/ledger') ? 10_000_000 : 1_000_000;
}

export function enforceRequestLimits(req: IncomingMessage, res: ServerResponse, maxBodyBytes: number): boolean {
  if (req.headers['content-length']) {
    const len = parseInt(req.headers['content-length'], 10);
    if (len > maxBodyBytes) {
      sendJson(res, 413, { error: 'request body too large' });
      return false;
    }
  }

  const url = req.url || '/';
  if (url.length > 8192) {
    sendJson(res, 414, { error: 'uri too long' });
    return false;
  }

  const headerSize = Object.entries(req.headers).reduce((sum, [k, v]) => {
    return sum + k.length + (Array.isArray(v) ? v.join(',').length : String(v).length);
  }, 0);

  if (headerSize > 16384) {
    sendJson(res, 431, { error: 'request headers too large' });
    return false;
  }

  const ct = req.headers['content-type'];
  if (req.method === 'POST' && ct && !ct.startsWith('application/json') && !ct.startsWith('application/x-www-form-urlencoded')) {
    sendJson(res, 415, { error: 'unsupported media type' });
    return false;
  }

  return true;
}

export function setSecurityHeaders(res: ServerResponse, publicUrl: string | undefined, nonce?: string): void {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('permissions-policy', 'geolocation=(), camera=(), microphone=()');
  res.setHeader('cross-origin-opener-policy', 'same-origin');

  if (publicUrl?.startsWith('https://')) {
    res.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
  }

  const cspParts = [
    "default-src 'none'",
    nonce ? `script-src 'nonce-${nonce}'` : "script-src 'none'",
    "style-src 'unsafe-inline'",
    "connect-src 'self'",
    "frame-ancestors 'none'",
  ];
  res.setHeader('content-security-policy', cspParts.join('; '));
}

export function setCookiePrefix(publicUrl: string | undefined): string {
  return publicUrl?.startsWith('https://') ? '__Host-archrig_session' : 'archrig_session';
}

export function validateDemoMode(demo: boolean, adminToken?: string, hasSso?: boolean): void {
  if (demo && (adminToken || hasSso)) {
    throw new Error('Demo mode cannot be enabled when ARCHRIG_ADMIN_TOKEN or SSO is configured. Demo mode must only run on sample data.');
  }
  if (demo) {
    console.warn('\n=== DEMO MODE ACTIVE ===');
    console.warn('This console is in PUBLIC DEMO mode.');
    console.warn('All data is SAMPLE DATA only.');
    console.warn('Never use demo mode with real credentials or agent activity.');
    console.warn('========================\n');
  }
}
