import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { generateKeys } from '../src/identity/keys.js';
import { writeCheckpoint, verifyAgainstCheckpoints } from '../src/ledger/anchor.js';
import { AuditLedger } from '../src/ledger/index.js';
import { LocalEd25519Signer } from '../src/crypto/local-ed25519.js';
import { LocalEcdsaSigner } from '../src/crypto/local-ecdsa.js';
import { existsSync, rmSync, mkdirSync, readFileSync } from 'fs';

const TEST_ROOT = '.archrig-test-crypto-anchor';
const TEST_LEDGER = `${TEST_ROOT}/.archrig/ledger.jsonl`;

describe('Anchoring with pluggable signers', () => {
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

  it('defaults to ed25519 for backward compatibility', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());

    expect(checkpoint.algorithm).toBe('ed25519');
    expect(checkpoint.keyId).toBe('local-ed25519');
    expect(checkpoint.publicKey).toBeTruthy();
  });

  it('signs with ECDSA P-256', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const signer = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer });

    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());

    expect(checkpoint.algorithm).toBe('ecdsa-p256-sha256');
    expect(checkpoint.keyId).toBe('local-ecdsa-prime256v1');
    expect(checkpoint.publicKey).toContain('-----BEGIN PUBLIC KEY-----');
  });

  it('signs with ECDSA P-384', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const signer = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer });

    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());

    expect(checkpoint.algorithm).toBe('ecdsa-p384-sha384');
    expect(checkpoint.keyId).toBe('local-ecdsa-secp384r1');
  });

  it('verifies ed25519 checkpoints', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const signer = new LocalEd25519Signer(TEST_ROOT);
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer });

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('verifies ECDSA P-256 checkpoints', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const signer = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer });

    // Provide trusted key
    const publicKey = await signer.publicKeyPem();
    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER, trustedKeys: [publicKey] });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('verifies ECDSA P-384 checkpoints', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const signer = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer });

    // Provide trusted key
    const publicKey = await signer.publicKeyPem();
    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER, trustedKeys: [publicKey] });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('verifies mixed algorithm checkpoints', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('event1', { data: 'one' });

    // First checkpoint with ed25519
    const ed25519Signer = new LocalEd25519Signer(TEST_ROOT);
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer: ed25519Signer });

    ledger.append('event2', { data: 'two' });

    // Second checkpoint with ECDSA P-384
    const p384Signer = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer: p384Signer });

    // Provide both trusted keys
    const ed25519Key = await ed25519Signer.publicKeyPem();
    const p384Key = await p384Signer.publicKeyPem();
    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER, trustedKeys: [ed25519Key, p384Key] });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('detects tampered checkpoint with ECDSA', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const signer = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer });

    // Get trusted key
    const publicKey = await signer.publicKeyPem();

    // Corrupt the checkpoint
    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());
    checkpoint.count = 999;
    const fs = await import('fs');
    fs.writeFileSync(checkpointPath, JSON.stringify(checkpoint) + '\n');

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER, trustedKeys: [publicKey] });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('signature'))).toBe(true);
  });

  it('checkpoint includes ledger event with algorithm info', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const signer = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1', { keyId: 'test-key' });
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer });

    const entries = ledger.entries();
    const anchorEvent = entries.find(e => e.event === 'anchor_written');

    expect(anchorEvent).toBeTruthy();
    expect(anchorEvent?.data.algorithm).toBe('ecdsa-p384-sha384');
    expect(anchorEvent?.data.keyId).toBe('test-key');
  });

  it('backward compatible with old ed25519 checkpoints', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    // Simulate old checkpoint format without algorithm field
    const { sign: cryptoSign } = await import('crypto');
    const { loadEd25519PrivateKey } = await import('../src/identity/keys.js');

    const checkpoint = {
      org: 'test-org',
      count: 1,
      headHash: ledger.entries()[0].hash,
      time: new Date().toISOString()
    };

    const privateKey = loadEd25519PrivateKey(TEST_ROOT);
    const dataBuffer = Buffer.from(JSON.stringify(checkpoint), 'utf-8');
    const signatureBuffer = cryptoSign(null, dataBuffer, { key: privateKey, format: 'pem' });

    const oldCheckpoint = {
      ...checkpoint,
      signature: signatureBuffer.toString('base64')
      // No algorithm, keyId, or publicKey fields
    };

    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    mkdirSync(`${TEST_ROOT}/.archrig/anchors`, { recursive: true });
    const fs = await import('fs');
    fs.writeFileSync(checkpointPath, JSON.stringify(oldCheckpoint) + '\n');

    // Should verify successfully with default ed25519
    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(true);
  });
});
