// Remote control plane client for killswitch and approvals.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import type { ArchRigConfig } from '../types.js';
import type { KillState } from './killswitch.js';
import type { ApprovalRecord } from '../approvals/queue.js';
import { stateDir } from '../runtime/contracts.js';
import { loadSession } from '../sso/login.js';

export interface RemoteKillStateResponse {
  all?: { killed: boolean; reason?: string; by?: string; at?: string } | null;
  sources?: Record<string, { killed: boolean; reason?: string; by?: string; at?: string }>;
  agents?: Record<string, { killed: boolean; reason?: string; by?: string; at?: string }>;
}

interface CachedState {
  timestamp: number;
  data: RemoteKillStateResponse;
}

function cachePath(root: string): string {
  return join(stateDir(root), 'remote-control.json');
}

/** The cache belongs to one console and one team; a cache for another url or source is ignored. */
function cacheKey(config: ArchRigConfig): string {
  return `${config.control?.url}|${config.control?.source}`;
}

function readCache(root: string, ttl: number, key: string): RemoteKillStateResponse | null {
  const path = cachePath(root);
  if (!existsSync(path)) return null;

  try {
    const cached: CachedState = JSON.parse(readFileSync(path, 'utf-8'));
    if ((cached as any).key === key && Date.now() - cached.timestamp < ttl * 1000) {
      return cached.data;
    }
  } catch {
    return null;
  }

  return null;
}

function writeCache(root: string, data: RemoteKillStateResponse, key: string): void {
  const dir = stateDir(root);
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  const cached: CachedState & { key: string } = {
    key,
    timestamp: Date.now(),
    data
  };

  writeFileSync(cachePath(root), JSON.stringify(cached, null, 2), { mode: 0o600 });
}

function resolveToken(config: ArchRigConfig, root: string): string | null {
  // First check environment variable
  const envToken = process.env.ARCHRIG_CONTROL_TOKEN;
  if (envToken) return envToken;

  // Fall back to stored SSO session
  try {
    const issuer = (config as any).sso?.issuer;
    const session = issuer ? loadSession(issuer) : undefined;
    if (session?.idToken) return session.idToken;
  } catch {
    // Ignore errors
  }

  return null;
}

/** Fetch remote kill state from control plane. */
export async function remoteKillState(
  config: ArchRigConfig,
  root: string,
  agent?: string,
  fetchImpl: typeof fetch = fetch
): Promise<KillState> {
  if (!config.control?.url || !config.control?.source) {
    return { killed: false };
  }

  const ttl = config.control.cache_seconds ?? 5;
  const timeout = config.control.timeout_ms ?? 1500;
  const onUnreachable = config.control.on_unreachable ?? 'last-known';

  // Try cache first
  const key = cacheKey(config);
  const cached = readCache(root, ttl, key);
  if (cached) {
    return extractKillState(cached, config.control.source, agent);
  }

  // Fetch from server
  try {
    const token = resolveToken(config, root);
    if (!token) {
      // No token - treat based on fail mode
      if (onUnreachable === 'closed') {
        return { killed: true, reason: 'No control plane token', scope: 'all' };
      }
      return { killed: false };
    }

    const url = `${config.control.url}/api/control/state?source=${encodeURIComponent(config.control.source)}`;
    const response = await fetchImpl(url, {
      headers: {
        authorization: `Bearer ${token}`
      },
      signal: AbortSignal.timeout(timeout)
    });

    if (!response.ok) {
      throw new Error(`Control plane returned ${response.status}`);
    }

    const data = (await response.json()) as RemoteKillStateResponse;
    writeCache(root, data, key);
    return extractKillState(data, config.control.source, agent);
  } catch (err) {
    // Unreachable - use cached state if available, otherwise fail based on mode
    try {
      const path = cachePath(root);
      if (existsSync(path)) {
        const cached: CachedState & { key?: string } = JSON.parse(readFileSync(path, 'utf-8'));
        if (onUnreachable === 'last-known' && cached.key === key) {
          return extractKillState(cached.data, config.control.source, agent);
        }
      }
    } catch {
      // Ignore cache read errors
    }

    if (onUnreachable === 'closed') {
      return { killed: true, reason: 'Control plane unreachable', scope: 'all' };
    }

    return { killed: false };
  }
}

function extractKillState(data: RemoteKillStateResponse, source: string, agent?: string): KillState {
  // Check global kill
  if (data.all?.killed) {
    return {
      killed: true,
      scope: 'all',
      reason: data.all.reason,
      by: data.all.by,
      at: data.all.at
    };
  }

  // Check source-level kill
  if (data.sources?.[source]?.killed) {
    const s = data.sources[source];
    return {
      killed: true,
      scope: 'source',
      reason: s.reason,
      by: s.by,
      at: s.at
    };
  }

  // Check agent-level kill
  if (agent && data.agents?.[agent]?.killed) {
    const a = data.agents[agent];
    return {
      killed: true,
      scope: agent,
      reason: a.reason,
      by: a.by,
      at: a.at
    };
  }

  return { killed: false };
}

/** Mirror an approval request to the control plane. */
export async function mirrorApproval(
  config: ArchRigConfig,
  root: string,
  approval: ApprovalRecord,
  fetchImpl: typeof fetch = fetch
): Promise<void> {
  if (!config.control?.url || !config.control?.source) {
    return;
  }

  const token = resolveToken(config, root);
  if (!token) return;

  const timeout = config.control.timeout_ms ?? 1500;

  try {
    const url = `${config.control.url}/api/control/approvals`;
    await fetchImpl(url, {
      method: 'POST',
      headers: {
        'authorization': `Bearer ${token}`,
        'content-type': 'application/json'
      },
      body: JSON.stringify({
        source: config.control.source,
        id: approval.id,
        agent: approval.agent,
        tool: approval.tool,
        argsHash: approval.argsHash,
        summary: approval.summary,
        minApprovers: approval.minApprovers,
        createdAt: approval.createdAt
      }),
      signal: AbortSignal.timeout(timeout)
    });
  } catch {
    // Ignore errors - mirroring is best effort
  }
}

/** Check if an approval exists on the control plane. */
export async function findRemoteApproval(
  config: ArchRigConfig,
  root: string,
  agent: string,
  tool: string,
  argsHash: string,
  fetchImpl: typeof fetch = fetch
): Promise<ApprovalRecord | undefined> {
  if (!config.control?.url || !config.control?.source) {
    return undefined;
  }

  const token = resolveToken(config, root);
  if (!token) return undefined;

  const timeout = config.control.timeout_ms ?? 1500;

  try {
    const url = `${config.control.url}/api/control/approvals?source=${encodeURIComponent(config.control.source)}&agent=${encodeURIComponent(agent)}&tool=${encodeURIComponent(tool)}&argsHash=${encodeURIComponent(argsHash)}`;
    const response = await fetchImpl(url, {
      headers: {
        authorization: `Bearer ${token}`
      },
      signal: AbortSignal.timeout(timeout)
    });

    if (!response.ok) return undefined;

    const data = (await response.json()) as { approval?: ApprovalRecord };
    if (data.approval?.status === 'approved' && data.approval.approvers.length >= data.approval.minApprovers) {
      return data.approval;
    }

    return undefined;
  } catch {
    return undefined;
  }
}

/** Mark a remote approval as consumed. */
export async function consumeRemoteApproval(
  config: ArchRigConfig,
  root: string,
  source: string,
  id: string,
  fetchImpl: typeof fetch = fetch
): Promise<boolean> {
  if (!config.control?.url) {
    return false;
  }

  const token = resolveToken(config, root);
  if (!token) return false;

  const timeout = config.control.timeout_ms ?? 1500;

  try {
    const url = `${config.control.url}/api/control/approvals/${encodeURIComponent(source)}/${encodeURIComponent(id)}/consume`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`
      },
      signal: AbortSignal.timeout(timeout)
    });
    // Only a 200 means this caller consumed it. A 400 means another caller already did.
    return res.status === 200;
  } catch {
    return false;
  }
}
