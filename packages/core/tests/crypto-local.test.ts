import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { LocalEd25519Signer, Ed25519Verifier } from '../src/crypto/local-ed25519.js';
import { LocalEcdsaSigner, EcdsaVerifier } from '../src/crypto/local-ecdsa.js';
import { verifySignature } from '../src/crypto/verify.js';
import { generateKeys } from '../src/identity/keys.js';
import { existsSync, rmSync, mkdirSync } from 'fs';

const TEST_ROOT = '.archrig-test-crypto-local';

describe('Local Ed25519 Signer', () => {
  beforeEach(() => {
    if (existsSync(TEST_ROOT)) {
      rmSync(TEST_ROOT, { recursive: true });
    }
    mkdirSync(TEST_ROOT, { recursive: true });
    generateKeys(TEST_ROOT);
  });

  afterEach(() => {
    if (existsSync(TEST_ROOT)) {
      rmSync(TEST_ROOT, { recursive: true });
    }
  });

  it('signs data with ed25519', async () => {
    const signer = new LocalEd25519Signer(TEST_ROOT);
    const data = Buffer.from('test data');

    const result = await signer.sign(data);

    expect(result.algorithm).toBe('ed25519');
    expect(result.keyId).toBe('local-ed25519');
    expect(result.signature).toBeInstanceOf(Buffer);
    expect(result.signature.length).toBeGreaterThan(0);
  });

  it('exports public key in PEM format', async () => {
    const signer = new LocalEd25519Signer(TEST_ROOT);
    const publicKey = await signer.publicKeyPem();

    expect(publicKey).toContain('-----BEGIN PUBLIC KEY-----');
    expect(publicKey).toContain('-----END PUBLIC KEY-----');
  });

  it('signature can be verified', async () => {
    const signer = new LocalEd25519Signer(TEST_ROOT);
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    const verifier = new Ed25519Verifier();
    const valid = verifier.verify(data, result.signature, publicKey, 'ed25519');

    expect(valid).toBe(true);
  });

  it('detects invalid signature', async () => {
    const signer = new LocalEd25519Signer(TEST_ROOT);
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    // Corrupt signature
    result.signature[0] ^= 0xff;

    const verifier = new Ed25519Verifier();
    const valid = verifier.verify(data, result.signature, publicKey, 'ed25519');

    expect(valid).toBe(false);
  });

  it('detects tampered data', async () => {
    const signer = new LocalEd25519Signer(TEST_ROOT);
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    const tamperedData = Buffer.from('tampered data');

    const verifier = new Ed25519Verifier();
    const valid = verifier.verify(tamperedData, result.signature, publicKey, 'ed25519');

    expect(valid).toBe(false);
  });

  it('supports custom key ID', async () => {
    const signer = new LocalEd25519Signer(TEST_ROOT, 'custom-key-id');
    const result = await signer.sign(Buffer.from('test'));

    expect(result.keyId).toBe('custom-key-id');
  });
});

describe('Local ECDSA P-256 Signer', () => {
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

  it('signs data with ECDSA P-256', async () => {
    const signer = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const data = Buffer.from('test data');

    const result = await signer.sign(data);

    expect(result.algorithm).toBe('ecdsa-p256-sha256');
    expect(result.keyId).toBe('local-ecdsa-prime256v1');
    expect(result.signature).toBeInstanceOf(Buffer);
    expect(result.signature.length).toBeGreaterThan(0);
  });

  it('exports public key in PEM format', async () => {
    const signer = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const publicKey = await signer.publicKeyPem();

    expect(publicKey).toContain('-----BEGIN PUBLIC KEY-----');
    expect(publicKey).toContain('-----END PUBLIC KEY-----');
  });

  it('signature can be verified', async () => {
    const signer = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    const verifier = new EcdsaVerifier();
    const valid = verifier.verify(data, result.signature, publicKey, 'ecdsa-p256-sha256');

    expect(valid).toBe(true);
  });

  it('detects invalid signature', async () => {
    const signer = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    result.signature[10] ^= 0xff;

    const verifier = new EcdsaVerifier();
    const valid = verifier.verify(data, result.signature, publicKey, 'ecdsa-p256-sha256');

    expect(valid).toBe(false);
  });

  it('generates keys on first use', async () => {
    const signer = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const keyPath = `${TEST_ROOT}/.archrig/keys/ecdsa-prime256v1.pem`;

    expect(existsSync(keyPath)).toBe(true);
  });

  it('reuses existing keys', async () => {
    const signer1 = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const publicKey1 = await signer1.publicKeyPem();

    const signer2 = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const publicKey2 = await signer2.publicKeyPem();

    expect(publicKey1).toBe(publicKey2);
  });
});

describe('Local ECDSA P-384 Signer', () => {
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

  it('signs data with ECDSA P-384', async () => {
    const signer = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');
    const data = Buffer.from('test data');

    const result = await signer.sign(data);

    expect(result.algorithm).toBe('ecdsa-p384-sha384');
    expect(result.keyId).toBe('local-ecdsa-secp384r1');
    expect(result.signature).toBeInstanceOf(Buffer);
  });

  it('signature can be verified', async () => {
    const signer = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    const verifier = new EcdsaVerifier();
    const valid = verifier.verify(data, result.signature, publicKey, 'ecdsa-p384-sha384');

    expect(valid).toBe(true);
  });

  it('P-256 and P-384 use different keys', async () => {
    const signer256 = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const signer384 = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');

    const publicKey256 = await signer256.publicKeyPem();
    const publicKey384 = await signer384.publicKeyPem();

    expect(publicKey256).not.toBe(publicKey384);
  });
});

describe('Unified Verifier', () => {
  beforeEach(() => {
    if (existsSync(TEST_ROOT)) {
      rmSync(TEST_ROOT, { recursive: true });
    }
    mkdirSync(TEST_ROOT, { recursive: true });
    generateKeys(TEST_ROOT);
  });

  afterEach(() => {
    if (existsSync(TEST_ROOT)) {
      rmSync(TEST_ROOT, { recursive: true });
    }
  });

  it('verifies ed25519 signatures', async () => {
    const signer = new LocalEd25519Signer(TEST_ROOT);
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    const valid = verifySignature(data, result.signature, publicKey, 'ed25519');
    expect(valid).toBe(true);
  });

  it('verifies ECDSA P-256 signatures', async () => {
    const signer = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    const valid = verifySignature(data, result.signature, publicKey, 'ecdsa-p256-sha256');
    expect(valid).toBe(true);
  });

  it('verifies ECDSA P-384 signatures', async () => {
    const signer = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    const valid = verifySignature(data, result.signature, publicKey, 'ecdsa-p384-sha384');
    expect(valid).toBe(true);
  });

  it('rejects signature with wrong algorithm', async () => {
    const signer = new LocalEd25519Signer(TEST_ROOT);
    const data = Buffer.from('test data');

    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    const valid = verifySignature(data, result.signature, publicKey, 'ecdsa-p256-sha256');
    expect(valid).toBe(false);
  });
});
