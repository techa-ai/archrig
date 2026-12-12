import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { verifySourceQuote } from './grounding.js';
import type { ArchRigConfig } from '../types.js';

export interface Claim { kind: string; value: string; source?: string; quote?: string }
export interface CheckLogEntry { passed: boolean; timestamp: string }
export interface ClaimResult { verified: boolean; reason?: string; control?: string }

/** Resolve a repo-relative path; refuse anything outside the repo root. */
function inRepo(root: string, p: string): string | null {
  if (typeof p !== 'string' || p === '') return null;
  const abs = resolve(root, p);
  const rel = relative(root, abs);
  if (rel.startsWith('..') || isAbsolute(rel)) return null;
  return abs;
}

function changedFiles(root: string): Set<string> {
  const run = (a: string[]) => {
    try { return execFileSync('git', a, { cwd: root, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'ignore'] }); }
    catch { return ''; }
  };
  const out = run(['diff', '--name-only', 'HEAD']) + '\n' + run(['diff', '--name-only', '--cached']) + '\n' + run(['ls-files', '--others', '--exclude-standard']);
  return new Set(out.split('\n').map(s => s.trim()).filter(Boolean));
}

const SOURCE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|kt|rb|cs|php|swift)$/;

function symbolExists(root: string, symbol: string): boolean {
  if (!/^[A-Za-z_$][\w$]*$/.test(symbol)) return false;
  let files: string[] = [];
  try {
    files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], { cwd: root, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'ignore'] })
      .split('\n').filter(f => SOURCE_EXT.test(f));
  } catch { return false; }
  const def = new RegExp(`\\b(function|class|interface|type|enum|const|let|var|def|fn|func|struct)\\s+${symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
  for (const f of files) {
    const abs = resolve(root, f);
    try {
      if (statSync(abs).size > 2_000_000) continue;
      if (def.test(readFileSync(abs, 'utf-8'))) return true;
    } catch { /* unreadable file: skip */ }
  }
  return false;
}

/**
 * Verify one claim against the repo and the server's own check log.
 * command_passed: value is "<stage>:<check name>" and must have been run BY THIS SERVER and passed.
 * source_quote: source and quote must be provided; source must be approved and quote must appear in it.
 */
export function verifyClaim(claim: Claim, checkLog: Map<string, CheckLogEntry>, root = process.cwd(), config?: ArchRigConfig): ClaimResult {
  const v = claim?.value;
  switch (claim?.kind) {
    case 'file_exists': {
      const abs = inRepo(root, v);
      if (!abs) return { verified: false, reason: 'path outside repo' };
      return existsSync(abs) ? { verified: true } : { verified: false, reason: 'not found' };
    }
    case 'file_changed': {
      const abs = inRepo(root, v);
      if (!abs) return { verified: false, reason: 'path outside repo' };
      return changedFiles(root).has(relative(root, abs)) ? { verified: true } : { verified: false, reason: 'not changed' };
    }
    case 'command_passed': {
      const log = checkLog.get(v);
      if (!log) return { verified: false, reason: 'not run by archrig; use run_checks, value is stage:check' };
      return log.passed ? { verified: true } : { verified: false, reason: 'ran and failed' };
    }
    case 'symbol_exists':
      return symbolExists(root, v) ? { verified: true } : { verified: false, reason: 'no definition found' };
    case 'source_quote': {
      if (!claim.source || !claim.quote) {
        return { verified: false, reason: 'source and quote are required', control: 'AR-GND-02' };
      }
      const approvedSources = config?.sources?.approved || [];
      const readFile = (path: string): string | null => {
        const abs = inRepo(root, path);
        if (!abs) return null;
        try {
          return readFileSync(abs, 'utf-8');
        } catch {
          return null;
        }
      };
      const result = verifySourceQuote(claim.source, claim.quote, approvedSources, readFile);
      return { verified: result.found, reason: result.reason, control: result.control };
    }
    default:
      return { verified: false, reason: 'unknown claim kind' };
  }
}
