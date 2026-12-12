// Shared runtime contracts. Every enforcement point (gateway, MCP proxy, Claude Code hook,
// MCP server) uses these types so decisions, ledger events and status look the same everywhere.
// Workers must not change existing names; add only with the lead's approval.

import { createHash } from 'crypto';
import { join } from 'path';

/** Directory that holds ArchRig runtime state for a repo. */
export function stateDir(root: string): string {
  return join(root, '.archrig');
}

/** Default ledger path for a repo. */
export function ledgerPath(root: string, configured?: string): string {
  return configured ? join(root, configured) : join(stateDir(root), 'ledger.jsonl');
}

/** sha256 hex of content. Ledger entries store hashes, never raw prompts or data. */
export function hashContent(content: string): string {
  return createHash('sha256').update(content).digest('hex');
}

export type FindingKind = 'pii' | 'secret' | 'injection';

export interface Finding {
  kind: FindingKind;
  /** Rule description or pattern name, never the matched value. */
  rule: string;
  /** Action the rule asks for. */
  action: 'block' | 'redact' | 'approve' | 'flag';
  /** Control id, for example AR-GOV-04. */
  control: string;
}

export interface TextVerdict {
  action: 'allow' | 'redact' | 'block';
  /** Text after redaction (same as input when allowed, empty when blocked). */
  text: string;
  findings: Finding[];
}

export interface ToolCall {
  agent: string;
  tool: string;
  args: Record<string, unknown>;
  /** Task scope from the agent token (ISM-2157). Narrows the call further when present. */
  task?: import('../identity/register.js').TaskScope;
}

export interface ToolVerdict {
  action: 'allow' | 'block' | 'approve';
  reasons: string[];
  /** Control ids that produced the decision. */
  controls: string[];
  /** Approval action category when action is 'approve'. */
  approvalAction?: string;
}

/** Ledger event names. Data must be metadata only: ids, decisions, controls, hashes. */
export const EVENTS = {
  gatewayRequest: 'gateway_request',
  registerVerified: 'register_verified',
  textDecision: 'text_decision',
  toolDecision: 'tool_decision',
  hookDecision: 'hook_decision',
  claimVerified: 'claim_verified',
  claimBlocked: 'claim_blocked',
  approvalRequested: 'approval_requested',
  approvalGranted: 'approval_granted',
  approvalDenied: 'approval_denied',
  kill: 'kill',
  resume: 'resume',
  tokenIssued: 'token_issued',
  tokenRejected: 'token_rejected',
  mcpManifestChanged: 'mcp_manifest_changed',
  anchorWritten: 'anchor_written',
  policyPublished: 'policy_published',
  policyPulled: 'policy_pulled',
  ssoLogin: 'sso_login',
  ssoRejected: 'sso_rejected',
  ledgerPushed: 'ledger_pushed',
  redteamRun: 'redteam_run',
  modelDetection: 'model_detection',
} as const;

export type EventName = (typeof EVENTS)[keyof typeof EVENTS];

// ---- v0.3 shared HTTP contracts (lead owned) ----
import type { IncomingMessage, ServerResponse } from 'http';

/** Who is calling a hosted endpoint, after SSO or token checks. */
export interface Principal {
  subject: string;
  /** 'admin' may publish policy and kill agents; 'approver' may approve; 'agent' may push ledger entries and pull policy; 'viewer' may read. */
  roles: Array<'admin' | 'approver' | 'agent' | 'viewer'>;
  email?: string;
  groups?: string[];
  via: 'sso' | 'agent-token' | 'local';
}

/** Resolves the caller, or null when unauthenticated. */
export type Authenticate = (req: IncomingMessage) => Promise<Principal | null>;

/**
 * A mountable HTTP handler. Returns true when it handled the request.
 * Each module serves only paths under its own prefix, e.g. /api/registry, /api/ledger, /dashboard.
 */
export type RouteHandler = (req: IncomingMessage, res: ServerResponse) => Promise<boolean>;

/** Read a JSON body with a size cap. Throws an Error with .status 400 or 413. */
export async function readJsonBody(req: IncomingMessage, maxBytes = 1_000_000): Promise<unknown> {
  const ct = req.headers['content-type'];
  if (ct && !ct.startsWith('application/json')) {
    throw Object.assign(new Error('content-type must be application/json'), { status: 415 });
  }

  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > maxBytes) throw Object.assign(new Error('body too large'), { status: 413 });
    chunks.push(chunk as Buffer);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString('utf-8') || 'null');
  } catch {
    throw Object.assign(new Error('invalid JSON'), { status: 400 });
  }

  function checkDepth(obj: unknown, depth: number, maxDepth: number): void {
    if (depth > maxDepth) {
      throw Object.assign(new Error('JSON depth exceeds limit'), { status: 400 });
    }
    if (obj && typeof obj === 'object') {
      for (const val of Object.values(obj)) {
        checkDepth(val, depth + 1, maxDepth);
      }
    }
  }

  checkDepth(parsed, 0, 20);
  return parsed;
}

export function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}
