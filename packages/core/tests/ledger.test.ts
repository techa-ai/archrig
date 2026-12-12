import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { AuditLedger } from '../src/ledger/index.js';
import { unlinkSync, existsSync, mkdirSync } from 'fs';

const TEST_LEDGER = '.archrig-test/ledger.jsonl';

describe('Audit ledger', () => {
  beforeEach(() => {
    if (existsSync(TEST_LEDGER)) {
      unlinkSync(TEST_LEDGER);
    }
  });

  afterEach(() => {
    if (existsSync(TEST_LEDGER)) {
      unlinkSync(TEST_LEDGER);
    }
  });

  it('creates hash-chained entries', () => {
    const ledger = new AuditLedger(TEST_LEDGER);

    ledger.append('test_event_1', { data: 'first' });
    ledger.append('test_event_2', { data: 'second' });

    const result = ledger.verify();
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('detects broken hash chain', async () => {
    mkdirSync('.archrig-test', { recursive: true });
    const ledger = new AuditLedger(TEST_LEDGER);

    ledger.append('event1', { data: 'one' });
    ledger.append('event2', { data: 'two' });

    // Manually corrupt the ledger
    const fs = await import('fs');
    const content = fs.readFileSync(TEST_LEDGER, 'utf-8');
    const lines = content.split('\n').filter(l => l.trim());
    const corrupted = lines[0] + '\n' + lines[1].replace(/"hash":"[^"]*"/, '"hash":"corrupted"') + '\n';
    fs.writeFileSync(TEST_LEDGER, corrupted);

    const result = ledger.verify();
    expect(result.valid).toBe(false);
    expect(result.errors.length).toBeGreaterThan(0);
  });

  it('verifies empty ledger', () => {
    const ledger = new AuditLedger('.archrig-test/empty.jsonl');
    const result = ledger.verify();
    expect(result.valid).toBe(true);
  });
});
