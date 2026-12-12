// OWNER: worker F (approvals, kill switch, stats).

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { renameSync } from 'fs';
import { AuditLedger as RealLedger } from '../ledger/index.js';
import { stateDir, ledgerPath, EVENTS } from '../runtime/contracts.js';
import type { ArchRigConfig } from '../types.js';
import { remoteKillState } from './remote.js';

export interface KillState {
  killed: boolean;
  /** 'all' or the agent id that was stopped. */
  scope?: string;
  reason?: string;
  by?: string;
  at?: string;
}

interface KillFile {
  all?: KillState;
  agents?: Record<string, KillState>;
}

interface Dependencies {
  AuditLedger: typeof import('../ledger/index.js').AuditLedger;
}

function getDeps(deps?: Dependencies) {
  return deps || {
    AuditLedger: RealLedger
  };
}

function controlDir(root: string): string {
  return join(stateDir(root), 'control');
}

function killPath(root: string): string {
  return join(controlDir(root), 'kill.json');
}

function readKillFile(root: string): KillFile {
  const path = killPath(root);
  if (!existsSync(path)) return {};
  return JSON.parse(readFileSync(path, 'utf-8')) as KillFile;
}

function writeKillFile(root: string, data: KillFile): void {
  const dir = controlDir(root);
  mkdirSync(dir, { recursive: true });

  const tmpPath = killPath(root) + '.tmp';
  const finalPath = killPath(root);

  writeFileSync(tmpPath, JSON.stringify(data, null, 2), { mode: 0o600 });
  // Atomic rename
  renameSync(tmpPath, finalPath);
}

/** True when all agents or this agent are stopped (AR-WCH-07). */
export function isKilled(root: string, agent?: string, config?: ArchRigConfig): KillState {
  // Check local state first
  const data = readKillFile(root);

  // Check global kill first
  if (data.all?.killed) {
    return data.all;
  }

  // Check agent-specific kill
  if (agent && data.agents?.[agent]?.killed) {
    return data.agents[agent];
  }

  // If no local kill and config has remote control, check remote
  // Note: This is intentionally synchronous but could be made async in a future version
  // For now, remote checking happens via a separate path in enforcement points

  return { killed: false };
}

/** Check kill state including remote control plane (async version). */
export async function isKilledWithRemote(root: string, agent?: string, config?: ArchRigConfig): Promise<KillState> {
  // Check local state first
  const localState = isKilled(root, agent);
  if (localState.killed) {
    return localState;
  }

  // Check remote control plane if configured
  if (config?.control) {
    const remoteState = await remoteKillState(config, root, agent);
    if (remoteState.killed) {
      return remoteState;
    }
  }

  return { killed: false };
}

export function kill(root: string, opts: { agent?: string; reason: string; by: string }, deps?: Dependencies): KillState {
  const data = readKillFile(root);
  const at = new Date().toISOString();

  const state: KillState = {
    killed: true,
    scope: opts.agent || 'all',
    reason: opts.reason,
    by: opts.by,
    at
  };

  if (opts.agent) {
    if (!data.agents) data.agents = {};
    data.agents[opts.agent] = state;
  } else {
    data.all = state;
  }

  writeKillFile(root, data);

  const { AuditLedger } = getDeps(deps);
  const ledger = new AuditLedger(ledgerPath(root));
  ledger.append(EVENTS.kill, {
    scope: state.scope,
    reason: opts.reason,
    by: opts.by
  });

  return state;
}

export function resume(root: string, opts: { agent?: string; by: string }, deps?: Dependencies): void {
  const data = readKillFile(root);

  if (opts.agent) {
    if (data.agents?.[opts.agent]) {
      delete data.agents[opts.agent];
    }
  } else {
    delete data.all;
  }

  writeKillFile(root, data);

  const { AuditLedger } = getDeps(deps);
  const ledger = new AuditLedger(ledgerPath(root));
  ledger.append(EVENTS.resume, {
    scope: opts.agent || 'all',
    by: opts.by
  });
}
