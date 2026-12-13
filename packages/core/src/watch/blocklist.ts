// The blocklist Watch learns. The firewall reads it, so an agent, a coding assistant or a CI job
// that tries to install a package Watch has seen listed as malware is stopped before it runs.
// Watch only ever adds entries; nothing here can loosen a policy.

import { existsSync, readFileSync } from 'fs';
import { join } from 'path';
import { parseShell } from '../runtime/shell.js';
import type { Blocklist } from './types.js';

export const blocklistPath = (root: string) => join(root, '.archrig', 'watch', 'blocklist.json');

export function loadBlocklist(root: string): Blocklist | undefined {
  const p = blocklistPath(root);
  if (!existsSync(p)) return undefined;
  try {
    const b = JSON.parse(readFileSync(p, 'utf-8')) as Blocklist;
    return Array.isArray(b?.packages) ? b : undefined;
  } catch { return undefined; }
}

export function mergeBlocklist(old: Blocklist | undefined, add: Blocklist['packages']): Blocklist {
  const out: Blocklist = { updated: new Date().toISOString(), packages: [...(old?.packages || [])] };
  for (const e of add) {
    const cur = out.packages.find((p) => p.ecosystem === e.ecosystem && p.name === e.name);
    if (!cur) { out.packages.push({ ...e }); continue; }
    cur.refs = [...new Set([...cur.refs, ...e.refs])];
    if (cur.versions === '*' || e.versions === '*') cur.versions = '*';
    else cur.versions = [...new Set([...cur.versions, ...e.versions])];
  }
  return out;
}

interface Spec { ecosystem: 'npm' | 'PyPI'; name: string; version?: string }

function npmSpec(s: string): Spec | undefined {
  if (!s || s.startsWith('-') || /^(\.|\/|~|file:|git\+|https?:|github:)/.test(s)) return undefined;
  const at = s.startsWith('@') ? s.indexOf('@', 1) : s.indexOf('@');
  const name = at > 0 ? s.slice(0, at) : s;
  const version = at > 0 ? s.slice(at + 1).replace(/^[=v]/, '') : undefined;
  return { ecosystem: 'npm', name: name.toLowerCase(), version: version || undefined };
}
function pySpec(s: string): Spec | undefined {
  if (!s || s.startsWith('-') || /^(\.|\/|git\+|https?:)/.test(s)) return undefined;
  const m = s.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:==([A-Za-z0-9._+!-]+))?/);
  return m ? { ecosystem: 'PyPI', name: m[1].toLowerCase(), version: m[2] } : undefined;
}

/** Package specs a shell command would install. */
export function installSpecs(command: string): Spec[] {
  const parsed = parseShell(command);
  const segs: string[][] = [[]];
  for (const t of parsed.tokens) {
    if (t.type === 'operator') segs.push([]);
    else if (t.type === 'word') segs[segs.length - 1].push(t.value);
  }
  const out: Spec[] = [];
  for (let argv of segs) {
    while (argv.length && /^(sudo|env|command|time|nice)$/.test(argv[0])) argv = argv.slice(1);
    if (!argv.length) continue;
    const bin = argv[0].split('/').pop()!;
    const rest = argv.slice(1);
    // Flags that take a value, so the value is not read as a package name.
    const VALUE_FLAGS = new Set(['-r', '--requirement', '-c', '--constraint', '-e', '--editable', '-i', '--index-url', '--extra-index-url', '-t', '--target', '-f', '--find-links', '--prefix', '--registry', '-w', '--workspace', '--tag', '--cache', '-p', '--package', '--filter', '--dir', '-C']);
    const positional = (xs: string[]) => { const o: string[] = []; for (let i = 0; i < xs.length; i++) { const x = xs[i]; if (x.startsWith('-')) { if (VALUE_FLAGS.has(x)) i++; continue; } o.push(x); } return o; };
    if (['npm', 'pnpm', 'yarn', 'bun', 'cnpm'].includes(bin)) {
      const sub = rest[0];
      if (['install', 'i', 'add', 'isntall', 'in'].includes(sub)) positional(rest.slice(1)).forEach((s) => { const x = npmSpec(s); if (x) out.push(x); });
      else if ((bin === 'pnpm' && sub === 'dlx') || (bin === 'npm' && sub === 'exec') || (bin === 'yarn' && sub === 'dlx')) { const x = npmSpec(positional(rest.slice(1))[0]); if (x) out.push(x); }
    } else if (['npx', 'bunx', 'pnpx'].includes(bin)) {
      const x = npmSpec(positional(rest)[0]); if (x) out.push(x);
    } else if (/^pip[0-9.]*$/.test(bin) || (bin === 'uv' && rest[0] === 'pip') || (/^python[0-9.]*$/.test(bin) && rest[0] === '-m' && /^pip/.test(rest[1] || ''))) {
      const i = rest.indexOf('install');
      if (i >= 0) positional(rest.slice(i + 1)).forEach((s) => { const x = pySpec(s); if (x) out.push(x); });
    }
  }
  return out;
}

/** Decide on a shell command. block: a listed version or a wholly malicious package.
 *  approve: the package has listed versions but the command names none, so a person checks. */
export function checkInstall(command: string, bl: Blocklist | undefined): { action: 'block' | 'approve'; reason: string } | undefined {
  if (!bl?.packages.length) return undefined;
  let ask: { action: 'approve'; reason: string } | undefined;
  for (const s of installSpecs(command)) {
    const e = bl.packages.find((p) => p.ecosystem === s.ecosystem && p.name.toLowerCase() === s.name);
    if (!e) continue;
    const refs = e.refs.slice(0, 2).join(', ');
    if (e.versions === '*') return { action: 'block', reason: `ArchRig Watch: ${s.name} is listed as malware (${refs})` };
    if (s.version && e.versions.includes(s.version)) return { action: 'block', reason: `ArchRig Watch: ${s.name}@${s.version} is listed as malware (${refs})` };
    if (!s.version || /[\^~<>*x|]/.test(s.version) || s.version === 'latest') ask = { action: 'approve', reason: `ArchRig Watch: some versions of ${s.name} are listed as malware (${refs}); pin a safe version or approve` };
  }
  return ask;
}
