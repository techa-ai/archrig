import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { generateKeys, loadSigningKey } from '../src/identity/keys.js';
import { issueToken, verifyToken } from '../src/identity/tokens.js';
import { existsSync, rmSync, mkdirSync } from 'fs';

const TEST_ROOT = '.archrig-test-identity';

describe('Identity and tokens', () => {
  beforeEach(() => {
    if (existsSync(TEST_ROOT)) {
      rmSync(TEST_ROOT, { recursive: true });
    }
    mkdirSync(TEST_ROOT, { recursive: true });
  });

  afterEach(() => {
    if (existsSync(TEST_ROOT)) {
      rmSync(TEST_ROOT, { recursive: true });
    }
  });

  it('generates keys on first use', () => {
    generateKeys(TEST_ROOT);
    expect(existsSync(`${TEST_ROOT}/.archrig/keys/signing.key`)).toBe(true);
    expect(existsSync(`${TEST_ROOT}/.archrig/keys/ed25519.pem`)).toBe(true);
    expect(existsSync(`${TEST_ROOT}/.archrig/keys/ed25519.pub.pem`)).toBe(true);
  });

  it('refuses to overwrite keys without force', () => {
    generateKeys(TEST_ROOT);
    expect(() => generateKeys(TEST_ROOT)).toThrow('already exist');
  });

  it('overwrites keys with force', () => {
    generateKeys(TEST_ROOT);
    const key1 = loadSigningKey(TEST_ROOT);
    generateKeys(TEST_ROOT, { force: true });
    const key2 = loadSigningKey(TEST_ROOT);
    expect(key1.toString('hex')).not.toBe(key2.toString('hex'));
  });

  it('issues and verifies a valid token', () => {
    const key = loadSigningKey(TEST_ROOT);
    const token = issueToken(key, { agent: 'agent-1', scopes: ['read', 'write'] });
    const result = verifyToken(key, token);

    expect(result.valid).toBe(true);
    expect(result.claims?.agent).toBe('agent-1');
    expect(result.claims?.scopes).toEqual(['read', 'write']);
  });

  it('caps TTL at 60 minutes', () => {
    const key = loadSigningKey(TEST_ROOT);
    const token = issueToken(key, { agent: 'agent-1', ttlMinutes: 120 });
    const result = verifyToken(key, token);

    expect(result.valid).toBe(true);
    if (result.claims) {
      const actualTTL = result.claims.exp - result.claims.iat;
      expect(actualTTL).toBeLessThanOrEqual(60 * 60);
    }
  });

  it('rejects expired tokens', () => {
    const key = loadSigningKey(TEST_ROOT);
    const token = issueToken(key, { agent: 'agent-1', ttlMinutes: -1 });
    const result = verifyToken(key, token);

    expect(result.valid).toBe(false);
    expect(result.error).toContain('expired');
  });

  it('rejects malformed tokens', () => {
    const key = loadSigningKey(TEST_ROOT);
    const result = verifyToken(key, 'not.a.token');

    expect(result.valid).toBe(false);
    expect(result.error).toBeTruthy();
  });

  it('rejects tokens with wrong signature', () => {
    const key1 = loadSigningKey(TEST_ROOT);
    const key2 = Buffer.from('0'.repeat(64), 'hex');

    const token = issueToken(key1, { agent: 'agent-1' });
    const result = verifyToken(key2, token);

    expect(result.valid).toBe(false);
    expect(result.error).toContain('signature');
  });

  it('rejects unknown token version', () => {
    const key = loadSigningKey(TEST_ROOT);
    const result = verifyToken(key, 'ar2.invalid.sig');

    expect(result.valid).toBe(false);
    expect(result.error).toContain('version');
  });

  it('includes unique jti in each token', () => {
    const key = loadSigningKey(TEST_ROOT);
    const token1 = issueToken(key, { agent: 'agent-1' });
    const token2 = issueToken(key, { agent: 'agent-1' });

    const result1 = verifyToken(key, token1);
    const result2 = verifyToken(key, token2);

    expect(result1.claims?.jti).not.toBe(result2.claims?.jti);
  });
});
