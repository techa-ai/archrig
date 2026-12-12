// CEF and JSONL format tests.

import { describe, it, expect } from 'vitest';
import { toCef, toJsonl } from '../src/siem/formats.js';
import { toOcsf } from '../src/siem/ocsf.js';
import { EVENTS } from '../src/runtime/contracts.js';
import type { LedgerEntry } from '../src/types.js';

describe('CEF format', () => {
  const baseEntry: LedgerEntry = {
    timestamp: '2026-12-12T10:00:00.000Z',
    event: EVENTS.toolDecision,
    data: { agent: 'test-agent', tool: 'bash', decision: 'allow' },
    hash: 'abc123',
    previousHash: 'xyz789',
  };

  it('produces valid CEF header', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');
    const cef = toCef(ocsf);

    expect(cef).toMatch(/^CEF:0\|Techa\|ArchRig\|0\.4\.1\|/);
  });

  it('includes ledger hash in custom fields', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');
    const cef = toCef(ocsf);

    expect(cef).toContain('cs1=abc123');
    expect(cef).toContain('cs1Label=LedgerHash');
    expect(cef).toContain('cs2=xyz789');
    expect(cef).toContain('cs2Label=PreviousHash');
  });

  it('escapes pipe and backslash characters', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      data: { agent: 'test|agent\\name', tool: 'bash', decision: 'allow' },
    };

    const ocsf = toOcsf(entry, '0.4.1');
    const cef = toCef(ocsf);

    expect(cef).toContain('test\\|agent\\\\name');
  });

  it('maps severity correctly', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      data: { agent: 'test', tool: 'bash', decision: 'block' },
    };

    const ocsf = toOcsf(entry, '0.4.1');
    const cef = toCef(ocsf);

    // Medium severity (3) maps to CEF 5
    expect(cef).toMatch(/\|5\|/);
  });

  it('includes actor and user fields', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');
    const cef = toCef(ocsf);

    expect(cef).toContain('suser=test-agent');
  });

  it('includes outcome field', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');
    const cef = toCef(ocsf);

    expect(cef).toContain('outcome=success');
  });
});

describe('JSONL format', () => {
  const baseEntry: LedgerEntry = {
    timestamp: '2026-12-12T10:00:00.000Z',
    event: EVENTS.toolDecision,
    data: { agent: 'test-agent', tool: 'bash', decision: 'allow' },
    hash: 'abc123',
    previousHash: 'xyz789',
  };

  it('produces valid JSON', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');
    const jsonl = toJsonl(ocsf);

    expect(() => JSON.parse(jsonl)).not.toThrow();
  });

  it('preserves all OCSF fields', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');
    const jsonl = toJsonl(ocsf);
    const parsed = JSON.parse(jsonl);

    expect(parsed.class_uid).toBe(6003);
    expect(parsed.unmapped.archrig_hash).toBe('abc123');
    expect(parsed.metadata.product.name).toBe('ArchRig');
  });

  it('contains no newlines (single line)', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');
    const jsonl = toJsonl(ocsf);

    expect(jsonl).not.toContain('\n');
  });
});
