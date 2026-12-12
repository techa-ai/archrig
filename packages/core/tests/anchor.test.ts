import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { generateKeys } from '../src/identity/keys.js';
import { writeCheckpoint, verifyAgainstCheckpoints } from '../src/ledger/anchor.js';
import { AuditLedger } from '../src/ledger/index.js';
import { existsSync, rmSync, mkdirSync, readFileSync, writeFileSync } from 'fs';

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

  it('writes a signed checkpoint', () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    expect(existsSync(checkpointPath)).toBe(true);

    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());
    expect(checkpoint.org).toBe('test-org');
    expect(checkpoint.count).toBe(1);
    expect(checkpoint.signature).toBeTruthy();
  });

  it('verifies valid checkpoints', () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('detects ledger rebuilt after checkpoint', () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('event1', { data: 'one' });
    ledger.append('event2', { data: 'two' });

    writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    // Rebuild the ledger from scratch
    rmSync(TEST_LEDGER);
    const newLedger = new AuditLedger(TEST_LEDGER);
    newLedger.append('event1', { data: 'one' });
    newLedger.append('event2', { data: 'two' });

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(false);
    expect(result.errors.some(e => e.includes('hash mismatch'))).toBe(true);
  });

  it('detects invalid checkpoint signature', () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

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

  it('handles empty ledger checkpoint', () => {
    mkdirSync(`${TEST_ROOT}/.archrig`, { recursive: true });
    writeFileSync(TEST_LEDGER, '');

    writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const checkpointPath = `${TEST_ROOT}/.archrig/anchors/archrig-checkpoints.jsonl`;
    const content = readFileSync(checkpointPath, 'utf-8');
    const checkpoint = JSON.parse(content.trim());
    expect(checkpoint.count).toBe(0);
    expect(checkpoint.headHash).toBe('');
  });

  it('writes to custom anchor location', () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('test_event', { data: 'test' });

    const customPath = `${TEST_ROOT}/custom-anchors`;
    writeCheckpoint(TEST_ROOT, { to: customPath, org: 'test-org', ledgerPath: TEST_LEDGER });

    expect(existsSync(`${customPath}/archrig-checkpoints.jsonl`)).toBe(true);
  });

  it('verifies multiple checkpoints in sequence', () => {
    const ledger = new AuditLedger(TEST_LEDGER);
    ledger.append('event1', { data: 'one' });

    writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    ledger.append('event2', { data: 'two' });
    writeCheckpoint(TEST_ROOT, { org: 'test-org', ledgerPath: TEST_LEDGER });

    const result = verifyAgainstCheckpoints(TEST_ROOT, { ledgerPath: TEST_LEDGER });
    expect(result.valid).toBe(true);
  });
});
