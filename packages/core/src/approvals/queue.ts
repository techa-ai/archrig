
import { randomBytes } from 'crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync, readdirSync } from 'fs';
import { join } from 'path';
import { renameSync, openSync, closeSync } from 'fs';
import { AuditLedger as RealLedger } from '../ledger/index.js';
import { loadConfig } from '../policy/loader.js';
import { stateDir, ledgerPath, EVENTS } from '../runtime/contracts.js';
import type { ArchRigConfig } from '../types.js';
import { mirrorApproval, findRemoteApproval, consumeRemoteApproval } from '../control/remote.js';

export interface ApprovalRequest {
  agent: string;
  tool: string;
  /** sha256 of the canonical JSON of the tool arguments. Raw args are never stored. */
  argsHash: string;
  action?: string;
  /** Short human summary without sensitive values. */
  summary: string;
}

export interface ApprovalRecord extends ApprovalRequest {
  id: string;
  status: 'pending' | 'approved' | 'denied';
  createdAt: string;
  approvers: string[];
  deniedBy?: string;
  reason?: string;
  minApprovers: number;
  consumedAt?: string;
  /** SSO-verified approver identities (issuer, subject hash, jti hash). */
  ssoApprovers?: Array<{ approver: string; issuer: string; subHash: string; jtiHash?: string }>;
}

interface Dependencies {
  AuditLedger: typeof import('../ledger/index.js').AuditLedger;
}

function getDeps(deps?: Dependencies) {
  return deps || {
    AuditLedger: RealLedger
  };
}

function approvalsDir(root: string): string {
  return join(stateDir(root), 'approvals');
}

function approvalPath(root: string, id: string): string {
  return join(approvalsDir(root), `${id}.json`);
}

function writeApproval(root: string, record: ApprovalRecord): void {
  const dir = approvalsDir(root);
  mkdirSync(dir, { recursive: true });

  const tmpPath = approvalPath(root, `${record.id}.tmp`);
  const finalPath = approvalPath(root, record.id);

  writeFileSync(tmpPath, JSON.stringify(record, null, 2), { mode: 0o600 });
  // Atomic rename
  renameSync(tmpPath, finalPath);
}

/** min_approvers from the repo config when the caller does not pass one. Falls back to 1. */
function configuredMinApprovers(root: string): number {
  for (const name of ['archrig.yaml', 'archrig.yml', '.archrig.yaml']) {
    const p = join(root, name);
    if (existsSync(p)) {
      try { return loadConfig(p).approvals?.min_approvers ?? 1; } catch { return 1; }
    }
  }
  return 1;
}

export function requestApproval(root: string, req: ApprovalRequest, minApprovers?: number, deps?: Dependencies, config?: ArchRigConfig): ApprovalRecord {
  const id = randomBytes(6).toString('hex');
  const record: ApprovalRecord = {
    ...req,
    id,
    status: 'pending',
    createdAt: new Date().toISOString(),
    approvers: [],
    minApprovers: Math.max(1, minApprovers ?? configuredMinApprovers(root))
  };

  writeApproval(root, record);

  const { AuditLedger } = getDeps(deps);
  const ledger = new AuditLedger(ledgerPath(root));
  ledger.append(EVENTS.approvalRequested, {
    id,
    agent: req.agent,
    tool: req.tool,
    argsHash: req.argsHash,
    action: req.action
  });

  // Mirror to control plane if configured (best effort, don't block)
  if (config?.control) {
    mirrorApproval(config, root, record).catch(() => {
      // Ignore mirror errors
    });
  }

  return record;
}

export function getApproval(root: string, id: string): ApprovalRecord | undefined {
  const path = approvalPath(root, id);
  if (!existsSync(path)) return undefined;
  return JSON.parse(readFileSync(path, 'utf-8')) as ApprovalRecord;
}

/** Atomically claim a single use approval. True for exactly one caller. */
function claimApproval(root: string, id: string): boolean {
  try {
    closeSync(openSync(join(approvalsDir(root), `${id}.consumed`), 'wx', 0o600));
    return true;
  } catch {
    return false;
  }
}

/** Find an existing approved record for exactly this agent, tool and args hash. */
export function findApproved(root: string, agent: string, tool: string, argsHash: string): ApprovalRecord | undefined {
  const dir = approvalsDir(root);
  if (!existsSync(dir)) return undefined;

  const files = readdirSync(dir).filter(f => f.endsWith('.json') && !f.endsWith('.tmp.json'));

  for (const file of files) {
    const record = JSON.parse(readFileSync(join(dir, file), 'utf-8')) as ApprovalRecord;
    if (
      record.status === 'approved' &&
      !record.consumedAt &&
      record.agent === agent &&
      record.tool === tool &&
      record.argsHash === argsHash
    ) {
      // Claim it first. Hooks run as separate processes, so two parallel tool calls could
      // both read this record as unused; only the one that creates the claim file wins.
      if (!claimApproval(root, record.id)) continue;
      record.consumedAt = new Date().toISOString();
      writeApproval(root, record);
      return record;
    }
  }

  return undefined;
}

/** Async version that also checks remote control plane. */
export async function findApprovedWithRemote(root: string, agent: string, tool: string, argsHash: string, config?: ArchRigConfig): Promise<ApprovalRecord | undefined> {
  // Check local approvals first
  const local = findApproved(root, agent, tool, argsHash);
  if (local) return local;

  // Check remote control plane if configured
  if (config?.control) {
    try {
      const remote = await findRemoteApproval(config, root, agent, tool, argsHash);
      if (remote) {
        // Use it only if the control plane confirms this caller consumed it.
        if (await consumeRemoteApproval(config, root, config.control.source, remote.id)) return remote;
      }
    } catch {
      // Ignore remote errors
    }
  }

  return undefined;
}

export interface SsoIdentity {
  approver: string;
  issuer: string;
  subHash: string;
  jtiHash?: string;
}

export function approve(root: string, id: string, approver: string, ssoIdentity?: SsoIdentity, deps?: Dependencies): ApprovalRecord {
  const record = getApproval(root, id);
  if (!record) throw new Error(`Approval ${id} not found`);
  if (record.status !== 'pending') throw new Error(`Approval ${id} is ${record.status}`);

  // Reject if approver is the requesting agent
  if (record.agent === approver) {
    throw new Error('Approver cannot be the requesting agent');
  }

  // Reject duplicates
  if (record.approvers.includes(approver)) {
    throw new Error(`${approver} has already approved this request`);
  }

  record.approvers.push(approver);

  // Store SSO identity if provided
  if (ssoIdentity) {
    if (!record.ssoApprovers) record.ssoApprovers = [];
    record.ssoApprovers.push(ssoIdentity);
  }

  // Move to approved if we have enough distinct approvers
  if (record.approvers.length >= record.minApprovers) {
    record.status = 'approved';

    const { AuditLedger } = getDeps(deps);
    const ledger = new AuditLedger(ledgerPath(root));
    ledger.append(EVENTS.approvalGranted, {
      id,
      agent: record.agent,
      tool: record.tool,
      approvers: record.approvers
    });
  }

  writeApproval(root, record);
  return record;
}

export function deny(root: string, id: string, approver: string, reason?: string, ssoIdentity?: SsoIdentity, deps?: Dependencies): ApprovalRecord {
  const record = getApproval(root, id);
  if (!record) throw new Error(`Approval ${id} not found`);
  if (record.status !== 'pending') throw new Error(`Approval ${id} is ${record.status}`);

  record.status = 'denied';
  record.deniedBy = approver;
  record.reason = reason;

  // Store SSO identity if provided
  if (ssoIdentity) {
    if (!record.ssoApprovers) record.ssoApprovers = [];
    record.ssoApprovers.push(ssoIdentity);
  }

  const { AuditLedger } = getDeps(deps);
  const ledger = new AuditLedger(ledgerPath(root));
  ledger.append(EVENTS.approvalDenied, {
    id,
    agent: record.agent,
    tool: record.tool,
    deniedBy: approver,
    reason
  });

  writeApproval(root, record);
  return record;
}

export function listApprovals(root: string, status?: ApprovalRecord['status']): ApprovalRecord[] {
  const dir = approvalsDir(root);
  if (!existsSync(dir)) return [];

  const files = readdirSync(dir).filter(f => f.endsWith('.json') && !f.endsWith('.tmp.json'));
  const records = files.map(f => JSON.parse(readFileSync(join(dir, f), 'utf-8')) as ApprovalRecord);

  if (status) {
    return records.filter(r => r.status === status);
  }

  return records;
}
