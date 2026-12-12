import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { generateKeys, loadEd25519PrivateKey, loadEd25519PublicKey } from '../src/identity/keys.js';
import { signEnvelope, verifyEnvelope } from '../src/a2a/sign.js';
import { existsSync, rmSync, mkdirSync } from 'fs';

const TEST_ROOT = '.archrig-test-a2a';

describe('Agent-to-agent signing', () => {
  let privateKey: string;
  let publicKey: string;

  beforeEach(() => {
    if (existsSync(TEST_ROOT)) {
      rmSync(TEST_ROOT, { recursive: true });
    }
    mkdirSync(TEST_ROOT, { recursive: true });
    generateKeys(TEST_ROOT);
    privateKey = loadEd25519PrivateKey(TEST_ROOT);
    publicKey = loadEd25519PublicKey(TEST_ROOT);
  });

  afterEach(() => {
    if (existsSync(TEST_ROOT)) {
      rmSync(TEST_ROOT, { recursive: true });
    }
  });

  it('signs and verifies a valid envelope', () => {
    const envelope = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test', data: 'hello' }
    });

    const result = verifyEnvelope(publicKey, envelope);
    expect(result.valid).toBe(true);
    expect(envelope.from).toBe('agent-a');
    expect(envelope.to).toBe('agent-b');
  });

  it('rejects envelope with wrong signature', () => {
    const envelope = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test' }
    });

    envelope.sig = 'corrupted';
    const result = verifyEnvelope(publicKey, envelope);
    expect(result.valid).toBe(false);
    expect(result.error).toContain('signature');
  });

  it('rejects envelope with modified body', () => {
    const envelope = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test' }
    });

    envelope.body.action = 'modified';
    const result = verifyEnvelope(publicKey, envelope);
    expect(result.valid).toBe(false);
    expect(result.error).toContain('hash mismatch');
  });

  it('rejects old envelopes', async () => {
    const envelope = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test' }
    });

    // Wait 100ms then verify with a 0.05 second max age
    await new Promise(resolve => setTimeout(resolve, 100));

    const result = verifyEnvelope(publicKey, envelope, { maxAgeSeconds: 0.05 });
    expect(result.valid).toBe(false);
    expect(result.error).toContain('too old');
  });

  it('detects replay attacks', () => {
    const envelope = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test' }
    });

    const seenNonces = new Set<string>();

    const result1 = verifyEnvelope(publicKey, envelope, { seenNonces });
    expect(result1.valid).toBe(true);

    const result2 = verifyEnvelope(publicKey, envelope, { seenNonces });
    expect(result2.valid).toBe(false);
    expect(result2.error).toContain('replay');
  });

  it('includes body hash in envelope', () => {
    const envelope = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test', value: 42 }
    });

    expect(envelope.bodyHash).toBeTruthy();
    expect(envelope.bodyHash.length).toBe(64); // SHA-256 hex
  });

  it('includes nonce in envelope', () => {
    const env1 = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test' }
    });

    const env2 = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test' }
    });

    expect(env1.nonce).not.toBe(env2.nonce);
  });

  it('rejects unsupported envelope version', () => {
    const envelope = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test' }
    });

    envelope.v = 999;
    const result = verifyEnvelope(publicKey, envelope);
    expect(result.valid).toBe(false);
    expect(result.error).toContain('version');
  });

  it('allows custom max age', () => {
    const envelope = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: { action: 'test' }
    });

    const result = verifyEnvelope(publicKey, envelope, { maxAgeSeconds: 600 });
    expect(result.valid).toBe(true);
  });

  it('signs complex nested body', () => {
    const envelope = signEnvelope(privateKey, {
      from: 'agent-a',
      to: 'agent-b',
      body: {
        action: 'deploy',
        config: { env: 'prod', replicas: 3 },
        metadata: { user: 'admin', timestamp: '2026-12-11' }
      }
    });

    const result = verifyEnvelope(publicKey, envelope);
    expect(result.valid).toBe(true);
  });
});
