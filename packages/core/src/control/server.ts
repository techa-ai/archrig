// Control plane server endpoints for remote killswitch and approvals.

import type { IncomingMessage, ServerResponse } from 'http';
import { existsSync, mkdirSync, readFileSync, writeFileSync, readdirSync, renameSync } from 'fs';
import { join } from 'path';
import type { RouteHandler, Authenticate, Principal } from '../runtime/contracts.js';
import { readJsonBody, sendJson, EVENTS, ledgerPath } from '../runtime/contracts.js';
import { AuditLedger } from '../ledger/index.js';

export interface ControlServerOptions {
  dataDir: string;
  authenticate: Authenticate;
}

interface KillRecord {
  killed: boolean;
  scope: string;
  reason?: string;
  by?: string;
  at?: string;
}

interface ControlState {
  all?: KillRecord;
  sources?: Record<string, KillRecord>;
  agents?: Record<string, KillRecord>;
}

interface ApprovalMirror {
  source: string;
  id: string;
  agent: string;
  tool: string;
  argsHash: string;
  summary: string;
  minApprovers: number;
  createdAt: string;
  status: 'pending' | 'approved' | 'denied';
  approvers: string[];
  deniedBy?: string;
  reason?: string;
  consumedAt?: string;
}

function controlDir(dataDir: string): string {
  return join(dataDir, 'control');
}

function killStatePath(dataDir: string): string {
  return join(controlDir(dataDir), 'kill.json');
}

function approvalsDir(dataDir: string): string {
  return join(controlDir(dataDir), 'approvals');
}

function approvalPath(dataDir: string, source: string, id: string): string {
  return join(approvalsDir(dataDir), `${source}_${id}.json`);
}

function readKillState(dataDir: string): ControlState {
  const path = killStatePath(dataDir);
  if (!existsSync(path)) return {};
  try {
    return JSON.parse(readFileSync(path, 'utf-8')) as ControlState;
  } catch {
    return {};
  }
}

function writeKillState(dataDir: string, state: ControlState): void {
  const dir = controlDir(dataDir);
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  const tmpPath = killStatePath(dataDir) + '.tmp';
  const finalPath = killStatePath(dataDir);

  writeFileSync(tmpPath, JSON.stringify(state, null, 2), { mode: 0o600 });
  renameSync(tmpPath, finalPath);
}

function validateSourceId(source: string): boolean {
  // Source IDs must be lowercase alphanumeric, dash or underscore, 1-64 chars
  return /^[a-z0-9_-]{1,64}$/.test(source);
}

function hasRole(principal: Principal, ...roles: Array<'admin' | 'approver' | 'viewer' | 'agent'>): boolean {
  return roles.some(role => principal.roles.includes(role));
}

function getPath(url: string): string {
  const idx = url.indexOf('?');
  return idx >= 0 ? url.slice(0, idx) : url;
}

/** What the console dashboard shows: kill state and approvals mirrored from every team. */
export function consoleView(dataDir: string): { kill: ControlState; approvals: ApprovalMirror[] } {
  const dir = approvalsDir(dataDir);
  const approvals: ApprovalMirror[] = [];
  if (existsSync(dir)) {
    for (const f of readdirSync(dir)) {
      if (!f.endsWith('.json')) continue;
      try { approvals.push(JSON.parse(readFileSync(join(dir, f), 'utf-8'))); } catch { /* skip unreadable */ }
    }
  }
  approvals.sort((a: any, b: any) => String(b.createdAt).localeCompare(String(a.createdAt)));
  return { kill: readKillState(dataDir), approvals: approvals.slice(0, 200) };
}

export function createControlHandler(opts: ControlServerOptions): RouteHandler {
  const { dataDir, authenticate } = opts;

  return async (req: IncomingMessage, res: ServerResponse): Promise<boolean> => {
    const path = getPath(req.url || '');

    if (!path.startsWith('/api/control')) {
      return false;
    }

    // All control endpoints require authentication
    const principal = await authenticate(req);
    if (!principal) {
      sendJson(res, 401, { error: 'Unauthorized' });
      return true;
    }

    // GET /api/control/state?source=<id>
    if (path === '/api/control/state' && req.method === 'GET') {
      if (!hasRole(principal, 'admin', 'approver', 'viewer', 'agent')) {
        sendJson(res, 403, { error: 'Forbidden' });
        return true;
      }

      const url = new URL(req.url || '', 'http://localhost');
      const source = url.searchParams.get('source');

      if (!source || !validateSourceId(source)) {
        sendJson(res, 400, { error: 'Invalid source parameter' });
        return true;
      }

      const state = readKillState(dataDir);

      // Filter agent kills by source (agents belong to sources)
      const agentKills: Record<string, KillRecord> = {};
      if (state.agents) {
        for (const [agent, record] of Object.entries(state.agents)) {
          // Agent names are global across teams, so every agent kill applies to every source.
          agentKills[agent] = record;
        }
      }

      sendJson(res, 200, {
        all: state.all || null,
        sources: state.sources || {},
        agents: agentKills
      });
      return true;
    }

    // POST /api/control/kill
    if (path === '/api/control/kill' && req.method === 'POST') {
      if (!hasRole(principal, 'admin', 'approver')) {
        sendJson(res, 403, { error: 'Forbidden: admin or approver role required' });
        return true;
      }

      try {
        const body = (await readJsonBody(req)) as {
          scope: 'all' | 'source' | 'agent';
          source?: string;
          agent?: string;
          reason: string;
        };

        if (!body.reason) {
          sendJson(res, 400, { error: 'reason required' });
          return true;
        }

        const state = readKillState(dataDir);
        const at = new Date().toISOString();

        const record: KillRecord = {
          killed: true,
          scope: body.scope,
          reason: body.reason,
          by: principal.subject,
          at
        };

        if (body.scope === 'all') {
          state.all = record;
        } else if (body.scope === 'source') {
          if (!body.source || !validateSourceId(body.source)) {
            sendJson(res, 400, { error: 'Invalid source' });
            return true;
          }
          if (!state.sources) state.sources = {};
          state.sources[body.source] = record;
        } else if (body.scope === 'agent') {
          if (!body.agent) {
            sendJson(res, 400, { error: 'agent required for agent scope' });
            return true;
          }
          if (!state.agents) state.agents = {};
          state.agents[body.agent] = record;
        } else {
          sendJson(res, 400, { error: 'Invalid scope' });
          return true;
        }

        writeKillState(dataDir, state);

        // Log to ledger
        const ledger = new AuditLedger(ledgerPath(join(dataDir, 'state')));
        ledger.append(EVENTS.kill, {
          scope: body.scope,
          source: body.source,
          agent: body.agent,
          reason: body.reason,
          by: principal.subject
        });

        sendJson(res, 200, { state: record });
      } catch (err) {
        const error = err as Error & { status?: number };
        sendJson(res, error.status || 400, { error: error.message });
      }
      return true;
    }

    // POST /api/control/resume
    if (path === '/api/control/resume' && req.method === 'POST') {
      if (!hasRole(principal, 'admin', 'approver')) {
        sendJson(res, 403, { error: 'Forbidden: admin or approver role required' });
        return true;
      }

      try {
        const body = (await readJsonBody(req)) as {
          scope: 'all' | 'source' | 'agent';
          source?: string;
          agent?: string;
        };

        const state = readKillState(dataDir);

        if (body.scope === 'all') {
          delete state.all;
        } else if (body.scope === 'source') {
          if (!body.source || !validateSourceId(body.source)) {
            sendJson(res, 400, { error: 'Invalid source' });
            return true;
          }
          if (state.sources) {
            delete state.sources[body.source];
          }
        } else if (body.scope === 'agent') {
          if (!body.agent) {
            sendJson(res, 400, { error: 'agent required for agent scope' });
            return true;
          }
          if (state.agents) {
            delete state.agents[body.agent];
          }
        } else {
          sendJson(res, 400, { error: 'Invalid scope' });
          return true;
        }

        writeKillState(dataDir, state);

        // Log to ledger
        const ledger = new AuditLedger(ledgerPath(join(dataDir, 'state')));
        ledger.append(EVENTS.resume, {
          scope: body.scope,
          source: body.source,
          agent: body.agent,
          by: principal.subject
        });

        sendJson(res, 200, { ok: true });
      } catch (err) {
        const error = err as Error & { status?: number };
        sendJson(res, error.status || 400, { error: error.message });
      }
      return true;
    }

    // POST /api/control/approvals - mirror approval request
    if (path === '/api/control/approvals' && req.method === 'POST') {
      if (!hasRole(principal, 'admin', 'approver', 'viewer', 'agent')) {
        sendJson(res, 403, { error: 'Forbidden' });
        return true;
      }

      try {
        const body = (await readJsonBody(req)) as {
          source: string;
          id: string;
          agent: string;
          tool: string;
          argsHash: string;
          summary: string;
          minApprovers: number;
          createdAt: string;
        };

        if (!body.source || !validateSourceId(body.source)) {
          sendJson(res, 400, { error: 'Invalid source' });
          return true;
        }
        // The id becomes part of a file name and a URL, so only plain ids are accepted.
        if (typeof body.id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(body.id)) {
          sendJson(res, 400, { error: 'Invalid id' });
          return true;
        }
        for (const k of ['agent', 'tool', 'argsHash', 'summary'] as const) {
          if (typeof body[k] !== 'string' || body[k].length > 500) {
            sendJson(res, 400, { error: `Invalid ${k}` });
            return true;
          }
        }

        const dir = approvalsDir(dataDir);
        mkdirSync(dir, { recursive: true, mode: 0o700 });

        const approval: ApprovalMirror = {
          ...body,
          status: 'pending',
          approvers: []
        };

        const path = approvalPath(dataDir, body.source, body.id);
        writeFileSync(path, JSON.stringify(approval, null, 2), { mode: 0o600 });

        sendJson(res, 200, { ok: true });
      } catch (err) {
        const error = err as Error & { status?: number };
        sendJson(res, error.status || 400, { error: error.message });
      }
      return true;
    }

    // GET /api/control/approvals?source=<id>&agent=<>&tool=<>&argsHash=<>
    if (path === '/api/control/approvals' && req.method === 'GET') {
      if (!hasRole(principal, 'admin', 'approver', 'viewer', 'agent')) {
        sendJson(res, 403, { error: 'Forbidden' });
        return true;
      }

      const url = new URL(req.url || '', 'http://localhost');
      const source = url.searchParams.get('source');
      const agent = url.searchParams.get('agent');
      const tool = url.searchParams.get('tool');
      const argsHash = url.searchParams.get('argsHash');
      const status = url.searchParams.get('status') as 'pending' | 'approved' | 'denied' | null;

      if (source && agent && tool && argsHash) {
        // Find specific approval
        if (!validateSourceId(source)) {
          sendJson(res, 400, { error: 'Invalid source' });
          return true;
        }

        const dir = approvalsDir(dataDir);
        if (!existsSync(dir)) {
          sendJson(res, 200, { approval: null });
          return true;
        }

        const files = readdirSync(dir).filter(f => f.startsWith(`${source}_`) && f.endsWith('.json'));
        for (const file of files) {
          const approval = JSON.parse(readFileSync(join(dir, file), 'utf-8')) as ApprovalMirror;
          if (
            approval.agent === agent &&
            approval.tool === tool &&
            approval.argsHash === argsHash &&
            !approval.consumedAt
          ) {
            sendJson(res, 200, { approval });
            return true;
          }
        }

        sendJson(res, 200, { approval: null });
        return true;
      }

      // List approvals (optionally filtered by status)
      const dir = approvalsDir(dataDir);
      if (!existsSync(dir)) {
        sendJson(res, 200, { approvals: [] });
        return true;
      }

      const files = readdirSync(dir).filter(f => f.endsWith('.json'));
      const approvals: ApprovalMirror[] = [];

      for (const file of files) {
        const approval = JSON.parse(readFileSync(join(dir, file), 'utf-8')) as ApprovalMirror;
        if (!status || approval.status === status) {
          approvals.push(approval);
        }
      }

      sendJson(res, 200, { approvals });
      return true;
    }

    // GET /api/control/approvals/<source>/<id>
    if (path.startsWith('/api/control/approvals/') && req.method === 'GET' && !path.includes('approve') && !path.includes('deny') && !path.includes('consume')) {
      if (!hasRole(principal, 'admin', 'approver', 'viewer', 'agent')) {
        sendJson(res, 403, { error: 'Forbidden' });
        return true;
      }

      const parts = path.split('/').filter(Boolean);
      if (parts.length !== 4) {
        sendJson(res, 404, { error: 'Not found' });
        return true;
      }

      const source = parts[2];
      const id = parts[3];

      if (!validateSourceId(source)) {
        sendJson(res, 400, { error: 'Invalid source' });
        return true;
      }

      const path2 = approvalPath(dataDir, source, id);
      if (!existsSync(path2)) {
        sendJson(res, 404, { error: 'Approval not found' });
        return true;
      }

      const approval = JSON.parse(readFileSync(path2, 'utf-8')) as ApprovalMirror;
      sendJson(res, 200, { approval });
      return true;
    }

    // POST /api/control/approvals/<source>/<id>/approve
    if (path.startsWith('/api/control/approvals/') && path.endsWith('/approve') && req.method === 'POST') {
      if (!hasRole(principal, 'admin', 'approver')) {
        sendJson(res, 403, { error: 'Forbidden: approver role required' });
        return true;
      }

      const parts = path.split('/').filter(Boolean);
      // /api/control/approvals/<source>/<id>/approve -> 6 parts
      if (parts.length !== 6) {
        sendJson(res, 404, { error: 'Not found' });
        return true;
      }

      const source = parts[3];
      const id = parts[4];

      if (!validateSourceId(source)) {
        sendJson(res, 400, { error: 'Invalid source' });
        return true;
      }

      const path2 = approvalPath(dataDir, source, id);
      if (!existsSync(path2)) {
        sendJson(res, 404, { error: 'Approval not found' });
        return true;
      }

      const approval = JSON.parse(readFileSync(path2, 'utf-8')) as ApprovalMirror;

      if (approval.status !== 'pending') {
        sendJson(res, 400, { error: `Approval is ${approval.status}` });
        return true;
      }

      // Reject if approver is the requesting agent
      if (approval.agent === principal.subject) {
        sendJson(res, 400, { error: 'Approver cannot be the requesting agent' });
        return true;
      }

      // Reject duplicates
      if (approval.approvers.includes(principal.subject)) {
        sendJson(res, 400, { error: `${principal.subject} has already approved this request` });
        return true;
      }

      approval.approvers.push(principal.subject);

      // Move to approved if we have enough distinct approvers
      if (approval.approvers.length >= approval.minApprovers) {
        approval.status = 'approved';

        const ledger = new AuditLedger(ledgerPath(join(dataDir, 'state')));
        ledger.append(EVENTS.approvalGranted, {
          source,
          id,
          agent: approval.agent,
          tool: approval.tool,
          approvers: approval.approvers
        });
      }

      writeFileSync(path2, JSON.stringify(approval, null, 2), { mode: 0o600 });

      sendJson(res, 200, { approval });
      return true;
    }

    // POST /api/control/approvals/<source>/<id>/deny
    if (path.startsWith('/api/control/approvals/') && path.endsWith('/deny') && req.method === 'POST') {
      if (!hasRole(principal, 'admin', 'approver')) {
        sendJson(res, 403, { error: 'Forbidden: approver role required' });
        return true;
      }

      const parts = path.split('/').filter(Boolean);
      // /api/control/approvals/<source>/<id>/deny -> 6 parts
      if (parts.length !== 6) {
        sendJson(res, 404, { error: 'Not found' });
        return true;
      }

      const source = parts[3];
      const id = parts[4];

      if (!validateSourceId(source)) {
        sendJson(res, 400, { error: 'Invalid source' });
        return true;
      }

      const path2 = approvalPath(dataDir, source, id);
      if (!existsSync(path2)) {
        sendJson(res, 404, { error: 'Approval not found' });
        return true;
      }

      const approval = JSON.parse(readFileSync(path2, 'utf-8')) as ApprovalMirror;

      if (approval.status !== 'pending') {
        sendJson(res, 400, { error: `Approval is ${approval.status}` });
        return true;
      }

      try {
        const body = (await readJsonBody(req)) as { reason?: string };

        approval.status = 'denied';
        approval.deniedBy = principal.subject;
        approval.reason = body.reason;

        const ledger = new AuditLedger(ledgerPath(join(dataDir, 'state')));
        ledger.append(EVENTS.approvalDenied, {
          source,
          id,
          agent: approval.agent,
          tool: approval.tool,
          deniedBy: principal.subject,
          reason: body.reason
        });

        writeFileSync(path2, JSON.stringify(approval, null, 2), { mode: 0o600 });

        sendJson(res, 200, { approval });
      } catch (err) {
        const error = err as Error & { status?: number };
        sendJson(res, error.status || 400, { error: error.message });
      }
      return true;
    }

    // POST /api/control/approvals/<source>/<id>/consume
    if (path.startsWith('/api/control/approvals/') && path.endsWith('/consume') && req.method === 'POST') {
      if (!hasRole(principal, 'admin', 'approver', 'viewer', 'agent')) {
        sendJson(res, 403, { error: 'Forbidden' });
        return true;
      }

      const parts = path.split('/').filter(Boolean);
      // /api/control/approvals/<source>/<id>/consume -> 6 parts
      if (parts.length !== 6) {
        sendJson(res, 404, { error: 'Not found' });
        return true;
      }

      const source = parts[3];
      const id = parts[4];

      if (!validateSourceId(source)) {
        sendJson(res, 400, { error: 'Invalid source' });
        return true;
      }

      const path2 = approvalPath(dataDir, source, id);
      if (!existsSync(path2)) {
        sendJson(res, 404, { error: 'Approval not found' });
        return true;
      }

      const approval = JSON.parse(readFileSync(path2, 'utf-8')) as ApprovalMirror;

      if (approval.consumedAt) {
        sendJson(res, 400, { error: 'Approval already consumed' });
        return true;
      }

      approval.consumedAt = new Date().toISOString();
      writeFileSync(path2, JSON.stringify(approval, null, 2), { mode: 0o600 });

      sendJson(res, 200, { ok: true });
      return true;
    }

    return false;
  };
}
