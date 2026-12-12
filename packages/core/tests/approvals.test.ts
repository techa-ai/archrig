import { describe, it, expect, beforeEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import {
  requestApproval,
  getApproval,
  approve,
  deny,
  listApprovals,
  findApproved,
  type ApprovalRequest
} from '../src/approvals/queue.js';

describe('Approvals', () => {
  let testRoot: string;

  // Fake ledger for testing
  const fakeLedger = {
    append: () => {}
  };

  const deps = {
    AuditLedger: class {
      append() {}
    }
  };

  beforeEach(() => {
    testRoot = mkdtempSync(join(tmpdir(), 'archrig-test-'));
  });

  afterEach(() => {
    rmSync(testRoot, { recursive: true, force: true });
  });

  it('creates approval request', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100 to vendor'
    };

    const record = requestApproval(testRoot, req, 1, deps);

    expect(record.id).toHaveLength(12);
    expect(record.status).toBe('pending');
    expect(record.agent).toBe('agent1');
    expect(record.tool).toBe('payment');
    expect(record.minApprovers).toBe(1);
    expect(record.approvers).toEqual([]);
  });

  it('retrieves approval by id', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 1, deps);
    const retrieved = getApproval(testRoot, record.id);

    expect(retrieved).toBeDefined();
    expect(retrieved!.id).toBe(record.id);
    expect(retrieved!.agent).toBe('agent1');
  });

  it('returns undefined for missing approval', () => {
    const result = getApproval(testRoot, 'nonexistent');
    expect(result).toBeUndefined();
  });

  it('approves request with single approver', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 1, deps);
    const approved = approve(testRoot, record.id, 'approver1', deps);

    expect(approved.status).toBe('approved');
    expect(approved.approvers).toEqual(['approver1']);
  });

  it('requires multiple approvers when minApprovers > 1', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 2, deps);

    // First approval
    const partial = approve(testRoot, record.id, 'approver1', deps);
    expect(partial.status).toBe('pending');
    expect(partial.approvers).toEqual(['approver1']);

    // Second approval
    const approved = approve(testRoot, record.id, 'approver2', deps);
    expect(approved.status).toBe('approved');
    expect(approved.approvers).toEqual(['approver1', 'approver2']);
  });

  it('rejects approval from requesting agent', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 1, deps);

    expect(() => approve(testRoot, record.id, 'agent1', deps)).toThrow(
      'Approver cannot be the requesting agent'
    );
  });

  it('rejects duplicate approver', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 2, deps);
    approve(testRoot, record.id, 'approver1', deps);

    expect(() => approve(testRoot, record.id, 'approver1', deps)).toThrow(
      'approver1 has already approved this request'
    );
  });

  it('denies approval request', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 1, deps);
    const denied = deny(testRoot, record.id, 'approver1', 'Too risky', deps);

    expect(denied.status).toBe('denied');
    expect(denied.deniedBy).toBe('approver1');
    expect(denied.reason).toBe('Too risky');
  });

  it('lists all approvals', () => {
    const req1: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };
    const req2: ApprovalRequest = {
      agent: 'agent2',
      tool: 'delete',
      argsHash: 'def456',
      summary: 'Delete data'
    };

    requestApproval(testRoot, req1, 1, deps);
    requestApproval(testRoot, req2, 1, deps);

    const all = listApprovals(testRoot);
    expect(all).toHaveLength(2);
  });

  it('filters approvals by status', () => {
    const req1: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };
    const req2: ApprovalRequest = {
      agent: 'agent2',
      tool: 'delete',
      argsHash: 'def456',
      summary: 'Delete data'
    };

    const record1 = requestApproval(testRoot, req1, 1, deps);
    requestApproval(testRoot, req2, 1, deps);

    approve(testRoot, record1.id, 'approver1', deps);

    const pending = listApprovals(testRoot, 'pending');
    expect(pending).toHaveLength(1);
    expect(pending[0].agent).toBe('agent2');

    const approved = listApprovals(testRoot, 'approved');
    expect(approved).toHaveLength(1);
    expect(approved[0].agent).toBe('agent1');
  });

  it('finds approved approval by exact match', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 1, deps);
    approve(testRoot, record.id, 'approver1', deps);

    const found = findApproved(testRoot, 'agent1', 'payment', 'abc123');
    expect(found).toBeDefined();
    expect(found!.id).toBe(record.id);
  });

  it('a parallel process that already claimed the approval wins', () => {
    const record = requestApproval(testRoot, { agent: 'a', tool: 'payment', argsHash: 'race', summary: 'Pay' }, 1, deps);
    approve(testRoot, record.id, 'approver1', deps);
    // Another hook process read the same unused record and claimed it first.
    writeFileSync(join(testRoot, '.archrig', 'approvals', `${record.id}.consumed`), '');
    expect(getApproval(testRoot, record.id)!.consumedAt).toBeUndefined();
    expect(findApproved(testRoot, 'a', 'payment', 'race')).toBeUndefined();
  });

  it('marks approval as consumed after findApproved', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 1, deps);
    approve(testRoot, record.id, 'approver1', deps);

    const found = findApproved(testRoot, 'agent1', 'payment', 'abc123');
    expect(found!.consumedAt).toBeDefined();

    // Second call should not find it
    const notFound = findApproved(testRoot, 'agent1', 'payment', 'abc123');
    expect(notFound).toBeUndefined();
  });

  it('does not find pending approval', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    requestApproval(testRoot, req, 1, deps);

    const found = findApproved(testRoot, 'agent1', 'payment', 'abc123');
    expect(found).toBeUndefined();
  });

  it('does not find approval with different agent', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 1, deps);
    approve(testRoot, record.id, 'approver1', deps);

    const found = findApproved(testRoot, 'agent2', 'payment', 'abc123');
    expect(found).toBeUndefined();
  });

  it('does not find approval with different tool', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 1, deps);
    approve(testRoot, record.id, 'approver1', deps);

    const found = findApproved(testRoot, 'agent1', 'delete', 'abc123');
    expect(found).toBeUndefined();
  });

  it('does not find approval with different argsHash', () => {
    const req: ApprovalRequest = {
      agent: 'agent1',
      tool: 'payment',
      argsHash: 'abc123',
      summary: 'Pay $100'
    };

    const record = requestApproval(testRoot, req, 1, deps);
    approve(testRoot, record.id, 'approver1', deps);

    const found = findApproved(testRoot, 'agent1', 'payment', 'different');
    expect(found).toBeUndefined();
  });
});
