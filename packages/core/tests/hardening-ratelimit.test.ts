import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { RateLimiter } from '../src/server/hardening.js';

describe('Rate limiter', () => {
  let limiter: RateLimiter;

  beforeEach(() => {
    limiter = new RateLimiter({
      general: { capacity: 10, refillRate: 2, lockoutThreshold: 3, lockoutDurationMs: 1000 },
      auth: { capacity: 3, refillRate: 1, lockoutThreshold: 2, lockoutDurationMs: 2000 },
    });
  });

  afterEach(() => {
    limiter.stop();
  });

  it('allows requests within capacity', () => {
    for (let i = 0; i < 10; i++) {
      const result = limiter.check('127.0.0.1', false);
      expect(result.allowed).toBe(true);
      expect(result.retryAfter).toBeUndefined();
    }
  });

  it('denies requests over capacity with retry after', () => {
    for (let i = 0; i < 10; i++) limiter.check('127.0.0.1', false);
    const result = limiter.check('127.0.0.1', false);
    expect(result.allowed).toBe(false);
    expect(result.retryAfter).toBeGreaterThan(0);
  });

  it('refills tokens over time', async () => {
    for (let i = 0; i < 10; i++) limiter.check('127.0.0.1', false);
    expect(limiter.check('127.0.0.1', false).allowed).toBe(false);
    await new Promise((r) => setTimeout(r, 600));
    expect(limiter.check('127.0.0.1', false).allowed).toBe(true);
  });

  it('locks out after repeated failures', () => {
    for (let i = 0; i < 3; i++) limiter.recordFailure('10.0.0.1');
    const result = limiter.check('10.0.0.1', false);
    expect(result.allowed).toBe(false);
    expect(result.retryAfter).toBeGreaterThan(0);
  });

  it('releases lockout after duration', async () => {
    // Failed credential checks use the auth lockout: 2 failures, 2 seconds.
    for (let i = 0; i < 2; i++) limiter.recordFailure('10.0.0.2');
    expect(limiter.check('10.0.0.2', false).allowed).toBe(false);
    await new Promise((r) => setTimeout(r, 2100));
    expect(limiter.check('10.0.0.2', false).allowed).toBe(true);
  });

  it('applies tighter limits for auth paths', () => {
    for (let i = 0; i < 3; i++) {
      expect(limiter.check('192.168.1.1', true).allowed).toBe(true);
    }
    expect(limiter.check('192.168.1.1', true).allowed).toBe(false);
  });

  it('isolates limits per IP', () => {
    for (let i = 0; i < 10; i++) limiter.check('1.1.1.1', false);
    expect(limiter.check('1.1.1.1', false).allowed).toBe(false);
    expect(limiter.check('2.2.2.2', false).allowed).toBe(true);
  });

  it('lockout applies only to the offending IP', () => {
    for (let i = 0; i < 3; i++) limiter.recordFailure('3.3.3.3');
    expect(limiter.check('3.3.3.3', true).allowed).toBe(false);
    expect(limiter.check('4.4.4.4', true).allowed).toBe(true);
  });
});
