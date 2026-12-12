import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { generateKeys } from '../src/identity/keys.js';
import { writeCheckpoint, verifyAgainstCheckpoints } from '../src/ledger/anchor.js';
import { AuditLedger } from '../src/ledger/index.js';
import { existsSync, rmSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { LocalEcdsaSigner } from '../src/crypto/local-ecdsa.js';
import { generateKeyPairSync } from 'crypto';

const TEST_ROOT = '.archrig-test-anchor';
const TEST_LEDGER = `${TEST_ROOT}/.archrig/ledger.jsonl`;

describe('Ledger anchoring', () => {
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

  it('writes a signed checkpoint', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    expect(existsSync(checkpointPath)).toBe(true);

    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());
    expect(checkpoint.org).toBe('test-org');
    expect(checkpoint.count).toBe(1);
    expect(checkpoint.signature).toBeTruthy();
    expect(checkpoint.algorithm).toBe('ed25519');
  });

  it('verifies valid checkpoints with local trusted key', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('detects ledger rebuilt after checkpoint', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('event1', { data: 'one' });
    ledger.append('event2', { data: 'two' });

    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    // Rebuild the ledger from scratch with one entry changed. An identical rebuild written in
    // the same millisecond is byte for byte the same ledger, so only a changed entry is an attack.
    rmSync(TEST_LEDGER);
    const newLedger = new AuditLedger(TEST_LEDGER);
    newLedger.append('event1', { data: 'one' });
    newLedger.append('event2', { data: 'altered' });

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('hash mismatch'))).toBe(true);
  });

  it('detects invalid checkpoint signature', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    // Corrupt the checkpoint signature
    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());
    checkpoint.signature = 'corrupted';
    writeFileSync(checkpointPath, JSON.stringify(checkpoint) + '\n');

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('signature'))).toBe(true);
  });

  it('fails when no trusted keys are configured', async () => {
    // Remove local key
    rmSync(`${TEST_ROOT}/.archrig/keys/ed25519.pub.pem`);

    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('No trusted keys'))).toBe(true);
  });

  it('fails when checkpoint is signed by an untrusted key', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    // Generate attacker keys
    const attackerRoot = '.archrig-test-attacker';
    if (existsSync(attackerRoot)) {
      rmSync(attackerRoot, { recursive: true });
    }
    mkdirSync(attackerRoot, { recursive: true });
    generateKeys(attackerRoot);

    await writeCheckpoint(attackerRoot, { org: 'test-org', ledgerPath: TEST_LEDGER, to: `${TEST_ROOT}/.archrig/anchors` });

    // Verify with the legitimate key
    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('not trusted'))).toBe(true);

    rmSync(attackerRoot, { recursive: true });
  });

  it('verifies P-384 checkpoint with explicit trusted keys', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const p384Signer = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer: p384Signer });

    const publicKey = await p384Signer.publicKeyPem();
    const trustedKeysPath = `${TEST_ROOT}/trusted-keys.pem`;
    writeFileSync(trustedKeysPath, publicKey);

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER, trustedKeysPath });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('fails when algorithm does not match key type', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    // Replace checkpoint with one that claims ECDSA but has ed25519 key
    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());
    checkpoint.algorithm = 'ecdsa-p384-sha384';
    writeFileSync(checkpointPath, JSON.stringify(checkpoint) + '\n');

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('does not match key type'))).toBe(true);
  });

  it('verifies old format checkpoints without algorithm field', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    // Manually create an old format checkpoint by signing the old payload
    const { LocalEd25519Signer } = await import('../src/crypto/local-ed25519.js');
    const signer = new LocalEd25519Signer(TEST_ROOT);

    const entries = ledger.entries();
    const baseCheckpoint = {
      org: 'test-org',
      count: entries.length,
      headHash: entries[entries.length - 1].hash,
      time: new Date().toISOString()
    };

    // Sign the old format payload (without algorithm and keyId)
    const signatureResult = await signer.sign(Buffer.from(JSON.stringify(baseCheckpoint), 'utf-8'));
    const publicKey = await signer.publicKeyPem();

    const oldCheckpoint = {
      ...baseCheckpoint,
      signature: signatureResult.signature.toString('base64'),
      publicKey
    };

    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    mkdirSync(`${TEST_ROOT}/.archrig/anchors`, { recursive: true });
    writeFileSync(checkpointPath, JSON.stringify(oldCheckpoint) + '\n');

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('handles empty ledger checkpoint', async () => {
    mkdirSync(`${TEST_ROOT}/.archrig`, { recursive: true });
    writeFileSync(TEST_LEDGER, '');

    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());
    expect(checkpoint.count).toBe(0);
    expect(checkpoint.headHash).toBe('');
  });

  it('writes to custom anchor location', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const customPath = `${TEST_ROOT}/custom-anchors`;
    await writeCheckpoint(TEST_ROOT, { to: customPath, org: 'test-org', ledgerPath: TEST_LEDGER });

    expect(existsSync(`${customPath}/archrig-checkpoints.jsonl`)).toBe(true);
  });

  it('verifies multiple checkpoints in sequence', async () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('event1', { data: 'one' });

    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    ledger.append('event2', { data: 'two' });
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(true);
  });

  it('supports multiple trusted keys from concatenated PEM file', async () => {
    // Generate two signers
    const signer1 = new LocalEcdsaSigner(TEST_ROOT, 'prime256v1');
    const signer2 = new LocalEcdsaSigner(TEST_ROOT, 'secp384r1');

    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('event1', { data: 'one' });
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer: signer1 });

    ledger.append('event2', { data: 'two' });
    await writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER, signer: signer2 });

    // Create concatenated trusted keys file
    const key1 = await signer1.publicKeyPem();
    const key2 = await signer2.publicKeyPem();
    const trustedKeysPath = `${TEST_ROOT}/trusted-keys.pem`;
    writeFileSync(trustedKeysPath, key1 + key2);

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER, trustedKeysPath });
    expect(result.valid).toBe(true);
  });
});
