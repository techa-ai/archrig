// AI agent register (ISM-2134, ISM-2135) and task scoped authorisation (ISM-2157).
//
// The register lives in archrig.yaml under `agents:`, so it is version controlled, reviewed and
// signed like the rest of the policy. Each entry names an agent (or a pattern of agents), its
// owner and purpose, the identities and credentials it uses (names only, never values), and the
// tools, paths and models it may use. Entries can only narrow the org policy, never widen it.

import type { MergedConfig } from '../types.js';
import { matchGlob } from '../runtime/glob.js';
import { parseShell } from '../runtime/shell.js';
import { toolNames } from '../runtime/firewall.js';

const SHELL_TOOLS = new Set(['Bash', 'bash', 'shell', 'exec', 'run_command', 'terminal']);

export interface AgentLimits {
  /** Model requests per minute through the gateway. */
  requests_per_minute?: number;
  /** Model tokens (input plus output) per UTC day through the gateway. */
  tokens_per_day?: number;
  /** Upper bound for max_tokens on each model request. */
  max_output_tokens?: number;
  /** Model requests in flight at once. */
  max_concurrent?: number;
}

export interface AgentEntry {
  /** Agent id or glob, for example "release-bot" or "claude-code:*". */
  id: string;
  owner: string;
  purpose: string;
  /** Identities assigned to the agent, for example a workload identity subject. */
  identities?: string[];
  /** User accounts and credentials it uses, by name or Keychain or vault pointer. Never values. */
  credentials?: string[];
  /** Tools it may use. When set, any other tool is blocked for this agent. */
  tools?: string[];
  /** Paths it may touch. When set, path arguments outside these globs are blocked. */
  paths?: string[];
  /** Model ids it may call through the gateway. */
  models?: string[];
  limits?: AgentLimits;
  /** Last review date, YYYY-MM-DD. */
  reviewed?: string;
  /** Entry stops working after this date, YYYY-MM-DD. */
  expires?: string;
}

/** Task scope carried in an agent token: the task's own, narrower permissions. */
export interface TaskScope {
  id: string;
  tools?: string[];
  paths?: string[];
}

export interface RegisterCheck {
  ok: boolean;
  entry?: AgentEntry;
  reason?: string;
}

/** The register entry for an agent: an exact id match wins over a pattern. */
export function findAgent(config: MergedConfig, agent: string): AgentEntry | undefined {
  const list = config.agents ?? [];
  return list.find((e) => e.id === agent) ?? list.find((e) => /[*?[]/.test(e.id) && matchGlob(e.id, agent));
}

function today(now: Date): string {
  return now.toISOString().slice(0, 10);
}

/**
 * Is this agent allowed to act at all? With identity.registered_only, an agent with no register
 * entry is refused. An expired entry is always refused.
 */
export function checkAgent(config: MergedConfig, agent: string, now = new Date()): RegisterCheck {
  const entry = findAgent(config, agent);
  if (!entry) {
    if (config.identity?.registered_only) return { ok: false, reason: `Agent ${agent} is not in the AI agent register` };
    return { ok: true };
  }
  if (entry.expires && entry.expires < today(now)) {
    return { ok: false, entry, reason: `Register entry for ${entry.id} expired on ${entry.expires}` };
  }
  return { ok: true, entry };
}

const PATH_KEYS = ['file_path', 'path', 'paths', 'file', 'filename', 'target', 'cwd', 'notebook_path'];

/** Same names the firewall uses (MCP bare names and cross agent aliases), compared without case. */
function toolAllowed(patterns: string[], tool: string): boolean {
  const names = toolNames(tool).map((n) => n.toLowerCase());
  return patterns.some((p) => names.some((n) => matchGlob(p.toLowerCase(), n)));
}

/** Every path value in the arguments, at any depth (for example MultiEdit edits[].file_path). */
export function pathValues(args: unknown, depth = 0, out: string[] = []): string[] {
  if (depth > 6 || args === null || typeof args !== 'object') return out;
  for (const [k, v] of Object.entries(args as Record<string, unknown>)) {
    if (PATH_KEYS.includes(k)) {
      for (const p of Array.isArray(v) ? v : [v]) if (typeof p === 'string') out.push(p);
    } else if (typeof v === 'object') {
      pathValues(v, depth + 1, out);
    }
  }
  return out;
}

/** Search tools with no path search the whole repo. */
const SEARCH_TOOLS = new Set(['glob', 'grep']);

function relative(p: string, root: string): string {
  if (p === root) return '.';
  if (p.startsWith(root + '/')) return p.slice(root.length + 1);
  return p.replace(/^\.\//, '');
}

function pathAllowed(patterns: string[], p: string, root: string): boolean {
  const rel = relative(p, root);
  return patterns.some((pat) => matchGlob(pat, rel) || (pat.endsWith('/**') && (rel === pat.slice(0, -3) || rel.startsWith(pat.slice(0, -2)))));
}

/**
 * Narrow a tool call by the agent's register entry and the task scope in its token.
 * Effective permission is the intersection: org policy, register entry and task must all allow it.
 * Returns the reasons to block, empty when the call is inside every scope.
 */
export function scopeReasons(
  entry: AgentEntry | undefined,
  task: TaskScope | undefined,
  tool: string,
  args: Record<string, unknown>,
  root = process.cwd(),
): string[] {
  const reasons: string[] = [];
  const scopes: Array<[string, string[] | undefined, string[] | undefined]> = [
    [`register entry ${entry?.id}`, entry?.tools, entry?.paths],
    [`task ${task?.id}`, task?.tools, task?.paths],
  ];
  for (const [name, tools, paths] of scopes) {
    if (tools && !toolAllowed(tools, tool)) reasons.push(`Tool ${tool} is outside ${name}`);
    if (paths) {
      if (SEARCH_TOOLS.has(tool.toLowerCase()) && PATH_KEYS.every((k) => args[k] === undefined)) {
        reasons.push(`Search with no path covers the whole repo, outside ${name}`);
      }
      for (const p of pathValues(args)) {
        if (!pathAllowed(paths, p, root)) reasons.push(`Path ${p} is outside ${name}`);
      }
      // Shell commands: every argument that looks like a path must be inside the scope too.
      const command = SHELL_TOOLS.has(tool) ? (args.command ?? args.cmd) : undefined;
      if (typeof command === 'string') {
        for (const a of parseShell(command).argv.slice(1).flatMap((x) => { const m = /^--?[\w.-]+=(.+)$/.exec(x); return m ? [m[1]] : [x]; })) {
          if ((a.includes('/') || a.startsWith('.')) && !pathAllowed(paths, a, root)) reasons.push(`Command argument ${a} is outside ${name}`);
        }
      }
    }
  }
  return reasons;
}

/** Tighter of two optional limits. */
function min(a?: number, b?: number): number | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return Math.min(a, b);
}

/** Gateway limits for an agent: the org default and its register entry, whichever is tighter. */
export function limitsFor(config: MergedConfig, entry?: AgentEntry): AgentLimits {
  const org = config.gateway?.limits ?? {};
  const own = entry?.limits ?? {};
  return {
    requests_per_minute: min(org.requests_per_minute, own.requests_per_minute),
    tokens_per_day: min(org.tokens_per_day, own.tokens_per_day),
    max_output_tokens: min(org.max_output_tokens, own.max_output_tokens),
    max_concurrent: min(org.max_concurrent, own.max_concurrent),
  };
}

export interface RegisterFinding {
  level: 'error' | 'warning';
  agent: string;
  message: string;
}

/**
 * Verify the register (ISM-2134): every entry complete, none expired or overdue for review, and
 * every agent seen in the ledger covered by an entry.
 */
export function verifyRegister(config: MergedConfig, seenAgents: string[], now = new Date(), reviewDays = 90): RegisterFinding[] {
  const out: RegisterFinding[] = [];
  const list = config.agents ?? [];
  const ids = new Set<string>();
  for (const e of list) {
    if (ids.has(e.id)) out.push({ level: 'error', agent: e.id, message: 'Duplicate register entry' });
    ids.add(e.id);
    if (!e.owner?.trim()) out.push({ level: 'error', agent: e.id, message: 'No owner' });
    if (!e.purpose?.trim()) out.push({ level: 'error', agent: e.id, message: 'No business purpose' });
    if (!e.tools) out.push({ level: 'warning', agent: e.id, message: 'No tool list, so the org policy alone limits it' });
    if (e.expires && e.expires < today(now)) out.push({ level: 'error', agent: e.id, message: `Expired on ${e.expires}` });
    if (!e.reviewed) out.push({ level: 'warning', agent: e.id, message: 'Never reviewed' });
    else if ((now.getTime() - Date.parse(e.reviewed + 'T00:00:00Z')) / 86_400_000 > reviewDays) {
      out.push({ level: 'warning', agent: e.id, message: `Last reviewed ${e.reviewed}, over ${reviewDays} days ago` });
    }
    for (const c of e.credentials ?? []) {
      if (/^(sk-|ghp_|xox|AKIA|-----BEGIN)/.test(c) || c.length > 80) {
        out.push({ level: 'error', agent: e.id, message: 'A credential looks like a secret value; record its name or vault pointer only' });
      }
    }
  }
  for (const agent of new Set(seenAgents)) {
    if (agent === 'unknown') continue;
    if (!findAgent(config, agent)) out.push({ level: config.identity?.registered_only ? 'error' : 'warning', agent, message: 'Seen in the ledger but not in the register' });
  }
  return out;
}
