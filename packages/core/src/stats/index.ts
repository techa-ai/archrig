// OWNER: worker F (approvals, kill switch, stats).

import { existsSync, readFileSync } from 'fs';
import { ledgerPath, EVENTS } from '../runtime/contracts.js';
import type { LedgerEntry } from '../types.js';

export interface Stats {
  events: Record<string, number>;
  claims?: {
    verified: number;
    blocked: number;
    verifiedRate: number | null;
    blockedRate: number | null;
  };
  tools?: {
    byAction: Record<string, number>;
    byControl: Record<string, number>;
  };
  hooks?: {
    byAction: Record<string, number>;
    byControl: Record<string, number>;
  };
  gateway?: {
    total: number;
    blocked: number;
    redacted: number;
  };
  agents?: Record<string, {
    events: number;
    tools?: number;
    claims?: { verified: number; blocked: number };
  }>;
  period?: {
    first: string;
    last: string;
  };
}

/** Read ledger entries from the repo ledger plus any extra ledger files, oldest first. */
export function readLedgerEntries(root: string, extraLedgers: string[] = []): Array<LedgerEntry & { source?: string }> {
  const read = (p: string, source?: string) => existsSync(p)
    ? readFileSync(p, 'utf-8').split('\n').filter(l => l.trim()).map(l => ({ ...(JSON.parse(l) as LedgerEntry), source }))
    : [];
  const all = [...read(ledgerPath(root)), ...extraLedgers.flatMap((p) => read(p, p))];
  return all.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
}

export function computeStats(root: string, agent?: string, extraLedgers: string[] = []): Stats {
  const entries = readLedgerEntries(root, extraLedgers);
  if (entries.length === 0) {
    return { events: {} };
  }

  const stats: Stats & Required<Pick<Stats, 'claims' | 'tools' | 'hooks' | 'gateway' | 'agents'>> = {
    events: {},
    claims: { verified: 0, blocked: 0, verifiedRate: null, blockedRate: null },
    tools: { byAction: {}, byControl: {} },
    hooks: { byAction: {}, byControl: {} },
    gateway: { total: 0, blocked: 0, redacted: 0 },
    agents: {}
  };

  let first: string | undefined;
  let last: string | undefined;

  for (const entry of entries) {
    // Filter by agent if specified
    if (agent && entry.data.agent !== agent) {
      continue;
    }

    // Track timestamps
    if (!first) first = entry.timestamp;
    last = entry.timestamp;

    // Count events
    stats.events[entry.event] = (stats.events[entry.event] || 0) + 1;

    // Claims
    if (entry.event === EVENTS.claimVerified) {
      stats.claims.verified++;
    } else if (entry.event === EVENTS.claimBlocked) {
      stats.claims.blocked++;
    }

    // Tool decisions
    if (entry.event === EVENTS.toolDecision) {
      const action = entry.data.action as string;
      const controls = entry.data.controls as string[];
      stats.tools.byAction[action] = (stats.tools.byAction[action] || 0) + 1;
      if (controls) {
        for (const control of controls) {
          stats.tools.byControl[control] = (stats.tools.byControl[control] || 0) + 1;
        }
      }
    }

    // Hook decisions
    if (entry.event === EVENTS.hookDecision) {
      const action = (entry.data.action ?? entry.data.decision) as string;
      const controls = entry.data.controls as string[];
      stats.hooks.byAction[action] = (stats.hooks.byAction[action] || 0) + 1;
      if (controls) {
        for (const control of controls) {
          stats.hooks.byControl[control] = (stats.hooks.byControl[control] || 0) + 1;
        }
      }
    }

    // Gateway requests
    if (entry.event === EVENTS.gatewayRequest) {
      stats.gateway.total++;
      const action = entry.data.action as string;
      if (action === 'block') stats.gateway.blocked++;
      if (action === 'redact') stats.gateway.redacted++;
    }

    // Per-agent breakdown
    const agentId = entry.data.agent as string | undefined;
    if (agentId && !agent) {
      if (!stats.agents![agentId]) {
        stats.agents![agentId] = { events: 0 };
      }
      stats.agents![agentId].events++;

      if (entry.event === EVENTS.toolDecision) {
        stats.agents![agentId].tools = (stats.agents![agentId].tools || 0) + 1;
      }

      if (entry.event === EVENTS.claimVerified || entry.event === EVENTS.claimBlocked) {
        if (!stats.agents![agentId].claims) {
          stats.agents![agentId].claims = { verified: 0, blocked: 0 };
        }
        if (entry.event === EVENTS.claimVerified) {
          stats.agents![agentId].claims!.verified++;
        } else {
          stats.agents![agentId].claims!.blocked++;
        }
      }
    }
  }

  // Compute rates
  const totalClaims = stats.claims.verified + stats.claims.blocked;
  if (totalClaims > 0) {
    stats.claims.verifiedRate = stats.claims.verified / totalClaims;
    stats.claims.blockedRate = stats.claims.blocked / totalClaims;
  }

  if (first && last) {
    stats.period = { first, last };
  }

  return stats;
}
