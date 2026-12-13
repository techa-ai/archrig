// What Watch scans in your repository: dependency lockfiles and AI tool settings files.

import { existsSync, readFileSync, readdirSync, statSync } from 'fs';
import { join, relative } from 'path';
import type { MergedConfig } from '../types.js';
import { scanSecrets } from '../runtime/secrets.js';
import type { Dependency, WatchFinding } from './types.js';

const SKIP = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'out', 'venv', '.venv', '__pycache__']);

function walk(root: string, match: (name: string) => boolean, depth = 4, out: string[] = [], dir = root): string[] {
  if (depth < 0) return out;
  let names: string[] = [];
  try { names = readdirSync(dir); } catch { return out; }
  for (const n of names) {
    if (SKIP.has(n)) continue;
    const p = join(dir, n);
    let st; try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) walk(root, match, depth - 1, out, p);
    else if (match(n)) out.push(p);
  }
  return out;
}

/** npm package-lock.json (v1, v2, v3) and pinned requirements*.txt. */
export function readDependencies(root: string, unreadable: string[] = []): Dependency[] {
  const out: Dependency[] = []; const seen = new Set<string>();
  const add = (d: Dependency) => { const k = `${d.ecosystem}:${d.name}@${d.version}`; if (!seen.has(k)) { seen.add(k); out.push(d); } };
  for (const f of walk(root, (n) => n === 'package-lock.json')) {
    const src = relative(root, f);
    let j: any; try { j = JSON.parse(readFileSync(f, 'utf-8')); } catch { unreadable.push(src); continue; }
    if (j.packages) {
      for (const [path, info] of Object.entries<any>(j.packages)) {
        if (!path || !info?.version || info.link) continue;
        const name = info.name || path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
        if (name) add({ ecosystem: 'npm', name, version: info.version, source: src });
      }
    } else if (j.dependencies) {
      const rec = (deps: Record<string, any>) => { for (const [name, info] of Object.entries(deps)) { if (info?.version) add({ ecosystem: 'npm', name, version: info.version, source: src }); if (info?.dependencies) rec(info.dependencies); } };
      rec(j.dependencies);
    }
  }
  for (const f of walk(root, (n) => /^requirements.*\.txt$/.test(n))) {
    const src = relative(root, f);
    for (const line of readFileSync(f, 'utf-8').split('\n')) {
      const m = line.replace(/#.*/, '').trim().match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)/);
      if (m) add({ ecosystem: 'PyPI', name: m[1].toLowerCase(), version: m[2], source: src });
    }
  }
  return out;
}

/** Settings files where AI tools and MCP servers keep their configuration, and often keys. */
export const AGENT_CONFIG_FILES = [
  '.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', '.vscode/settings.json', '.claude/settings.json',
  '.claude/settings.local.json', '.gemini/settings.json', '.codex/config.toml', '.continue/config.json', '.windsurf/mcp.json',
];

export function scanAgentConfigs(root: string, config: MergedConfig): { findings: WatchFinding[]; scanned: number } {
  const findings: WatchFinding[] = []; let scanned = 0;
  for (const rel of AGENT_CONFIG_FILES) {
    const p = join(root, rel);
    if (!existsSync(p)) continue;
    scanned++;
    const hits = scanSecrets(config, readFileSync(p, 'utf-8'));
    if (!hits.length) continue;
    const rules = [...new Set(hits.map((h) => h.rule))];
    findings.push({ kind: 'secret_in_agent_config', severity: 'high', subject: rel,
      detail: `${hits.length} key${hits.length > 1 ? 's' : ''} in plain text (${rules.slice(0, 3).join(', ')}). Any extension or agent that reads this file can take ${hits.length > 1 ? 'them' : 'it'}.`,
      refs: [], action: 'alerted', fix: 'Move the key to an environment variable or secret store, then rotate it.' });
  }
  return { findings, scanned };
}
