// OCSF mapping tests: verify correct class_uid, activity_id, severity, status, and chain integrity.

import { describe, it, expect } from 'vitest';
import { toOcsf } from '../src/siem/ocsf.js';
import { EVENTS } from '../src/runtime/contracts.js';
import type { LedgerEntry } from '../src/types.js';

describe('OCSF mapping', () => {
  const baseEntry: LedgerEntry = {
    timestamp: '2026-12-12T10:00:00.000Z',
    event: EVENTS.toolDecision,
    data: { agent: 'test-agent', tool: 'bash', decision: 'allow' },
    hash: 'abc123',
    previousHash: 'xyz789',
  };

  it('maps tool_decision to API Activity (6003)', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');

    expect(ocsf.class_uid).toBe(6003);
    expect(ocsf.category_uid).toBe(6);
    expect(ocsf.activity_id).toBe(2); // Read
    expect(ocsf.type_uid).toBe(600302);
  });

  it('includes metadata with ArchRig product details', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');

    expect(ocsf.metadata.product.name).toBe('ArchRig');
    expect(ocsf.metadata.product.vendor_name).toBe('Techa');
    expect(ocsf.metadata.product.version).toBe('0.4.1');
    expect(ocsf.metadata.version).toBe('1.3.0');
  });

  it('preserves ledger hash chain in unmapped', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');

    expect(ocsf.unmapped.archrig_hash).toBe('abc123');
    expect(ocsf.unmapped.archrig_prev_hash).toBe('xyz789');
    expect(ocsf.unmapped.archrig_event).toBe('tool_decision');
  });

  it('maps approval_granted to Authentication (3002) with success', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      event: EVENTS.approvalGranted,
      data: { subject: 'admin@example.com', action: 'deploy' },
    };

    const ocsf = toOcsf(entry, '0.4.1');

    expect(ocsf.class_uid).toBe(3002);
    expect(ocsf.category_uid).toBe(3);
    expect(ocsf.status_id).toBe(1); // Success
    expect(ocsf.user?.name).toBe('admin@example.com');
  });

  it('maps approval_denied to Authentication with failure', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      event: EVENTS.approvalDenied,
      data: { subject: 'user@example.com' },
    };

    const ocsf = toOcsf(entry, '0.4.1');

    expect(ocsf.class_uid).toBe(3002);
    expect(ocsf.status_id).toBe(2); // Failure
  });

  it('maps kill to Application Lifecycle (6002) with medium severity', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      event: EVENTS.kill,
      data: { agent: 'rogue-agent' },
    };

    const ocsf = toOcsf(entry, '0.4.1');

    expect(ocsf.class_uid).toBe(6002);
    expect(ocsf.activity_id).toBe(4); // Stop
    expect(ocsf.severity_id).toBe(3); // Medium
  });

  it('maps resume to Application Lifecycle with info severity', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      event: EVENTS.resume,
      data: { agent: 'test-agent' },
    };

    const ocsf = toOcsf(entry, '0.4.1');

    expect(ocsf.class_uid).toBe(6002);
    expect(ocsf.activity_id).toBe(3); // Start
    expect(ocsf.severity_id).toBe(1); // Informational
  });

  it('maps policy_published to Entity Management (3004)', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      event: EVENTS.policyPublished,
      data: { org: 'acme-corp', layer: 'org' },
    };

    const ocsf = toOcsf(entry, '0.4.1');

    expect(ocsf.class_uid).toBe(3004);
    expect(ocsf.activity_id).toBe(1); // Create
  });

  it('maps blocked decision to failure status and medium severity', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      data: { agent: 'test', tool: 'bash', decision: 'block', controls: ['AR-SEC-01'] },
    };

    const ocsf = toOcsf(entry, '0.4.1');

    expect(ocsf.status_id).toBe(2); // Failure
    expect(ocsf.severity_id).toBe(3); // Medium
  });

  it('maps allowed decision to success status and info severity', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      data: { agent: 'test', tool: 'bash', decision: 'allow' },
    };

    const ocsf = toOcsf(entry, '0.4.1');

    expect(ocsf.status_id).toBe(1); // Success
    expect(ocsf.severity_id).toBe(1); // Informational
  });

  it('includes actor details when agent is present', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');

    expect(ocsf.actor?.user?.name).toBe('test-agent');
    expect(ocsf.actor?.user?.type).toBe('System');
  });

  it('includes API operation and response for tool decisions', () => {
    const ocsf = toOcsf(baseEntry, '0.4.1');

    expect(ocsf.api?.operation).toBe('tool_decision');
    expect(ocsf.api?.request?.uid).toBe('abc123');
    expect(ocsf.api?.response?.code).toBe(200);
    expect(ocsf.api?.response?.message).toBe('allow');
  });

  it('maps unknown event to Base Event (class 0)', () => {
    const entry: LedgerEntry = {
      ...baseEntry,
      event: 'unknown_event',
    };

    const ocsf = toOcsf(entry, '0.4.1');

    expect(ocsf.class_uid).toBe(0);
    expect(ocsf.activity_id).toBe(99); // Other
  });
});
