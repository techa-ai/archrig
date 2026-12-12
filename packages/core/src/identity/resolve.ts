// Who is calling: an ArchRig agent token in ARCHRIG_AGENT_TOKEN, when present, names the agent and
// carries its task scope. A token that is present but invalid is an error, never a silent fallback.

import { verifyToken, loadSigningKey } from './tokens.js';
import type { TaskScope } from './register.js';

export interface CallerIdentity {
  agent: string;
  task?: TaskScope;
  error?: string;
}

export function resolveCaller(root: string, fallbackAgent: string, token = process.env.ARCHRIG_AGENT_TOKEN): CallerIdentity {
  if (!token) return { agent: fallbackAgent };
  let key: Buffer;
  try {
    key = loadSigningKey(root);
  } catch (err) {
    return { agent: fallbackAgent, error: `cannot load signing key: ${err instanceof Error ? err.message : String(err)}` };
  }
  const r = verifyToken(key, token);
  if (!r.valid || !r.claims) return { agent: fallbackAgent, error: `agent token rejected: ${r.error}` };
  return { agent: r.claims.agent, task: r.claims.task };
}
