// ArchRig Watch runner: learn, scan, act.
//   learn  public feeds: CISA known exploited vulnerabilities, OSV (vulnerabilities and malware).
//   scan   dependency lockfiles, AI tool and MCP settings files, your email domains, lookalike domains.
//   act    block installs of malware, list lookalike domains for your email filter, record every
//          finding in the signed ledger, and fail the run when something serious is found.

import { mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';
import { promises as dnsp } from 'dns';
import type { MergedConfig } from '../types.js';
import { AuditLedger } from '../ledger/index.js';
import { ledgerPath } from '../runtime/contracts.js';
import { fetchKev, matchKev, checkOsv, maliciousVersions, escalateExploited, type KevEntry } from './feeds.js';
import { readDependencies, scanAgentConfigs } from './inventory.js';
import { findSboms, readSbom, readMoreLockfiles } from './sbom.js';
import { writeGitlabReports } from './gitlab.js';
import { isAbsolute, resolve } from 'path';
import { checkEmailAuth, checkLookalikes } from './domains.js';
import { blocklistPath, loadBlocklist, mergeBlocklist } from './blocklist.js';
import type { Blocklist, Fetcher, Resolver, ScreenerConfig, WatchFinding, WatchReport } from './types.js';

export * from './types.js';
export { checkInstall, installSpecs, loadBlocklist } from './blocklist.js';
export { lookalikes } from './domains.js';

export const systemResolver: Resolver = {
  txt: async (n) => (await dnsp.resolveTxt(n)).map((r) => r.join('')),
  mx: async (n) => (await dnsp.resolveMx(n)).map((r) => r.exchange),
  a: async (n) => dnsp.resolve4(n),
};

export const systemFetcher: Fetcher = async (url, init) => {
  const r = await fetch(url, { ...init, signal: AbortSignal.timeout(30_000) });
  return { ok: r.ok, status: r.status, json: () => r.json() };
};

export interface WatchDeps { fetcher?: Fetcher; dns?: Resolver; now?: () => Date }

const RANK = { critical: 0, high: 1, medium: 2, low: 3 } as const;

export function screenerConfig(config: MergedConfig): ScreenerConfig {
  return ((config.watch as any)?.screener || {}) as ScreenerConfig;
}

export async function runWatch(root: string, config: MergedConfig, deps: WatchDeps = {}, opts: { gitlab?: boolean } = {}): Promise<WatchReport> {
  const fetcher = deps.fetcher || systemFetcher, dns = deps.dns || systemResolver;
  const sc = screenerConfig(config); const on = { packages: true, exploited: true, agent_configs: true, email: true, lookalikes: true, ...(sc.checks || {}) };
  const findings: WatchFinding[] = [];
  const report: WatchReport = { ranAt: (deps.now?.() || new Date()).toISOString(), learned: { kevEntries: 0, advisoriesChecked: 0, feedErrors: 0 }, scanned: { dependencies: 0, agentConfigs: 0, domains: 0, lookalikesTried: 0 }, findings };
  const feedError = (what: string, e: unknown) => { report.learned.feedErrors++; findings.push({ kind: 'feed_error', severity: 'medium', subject: what, detail: `Could not read: ${(e as Error).message}. This check did not run.`, refs: [], action: 'alerted' }); };

  let toBlock: Blocklist['packages'] = []; let allDeps: import('./types.js').Dependency[] = [];
  if (on.packages) {
    const unreadable: string[] = [];
    const all = [...readDependencies(root, unreadable), ...readMoreLockfiles(root),
      ...[...new Set([...findSboms(root), ...(sc.sboms || []).map((f) => isAbsolute(f) ? f : resolve(root, f))])].flatMap((f) => readSbom(f, root, unreadable))];
    for (const f of unreadable) findings.push({ kind: 'scan_error', severity: 'medium', subject: f, detail: 'Could not be parsed, so its packages were not checked.', refs: [], action: 'alerted', fix: 'Fix or regenerate the file, then run Watch again.' });
    const seen = new Set<string>(); const deps = all.filter((d) => { const k = `${d.ecosystem}|${d.name}|${d.version}|${d.image || ''}`; if (d.ecosystem === 'unsupported' || seen.has(k)) return false; seen.add(k); return true; });
    report.scanned.dependencies = deps.length; report.scanned.notChecked = all.filter((d) => d.ecosystem === 'unsupported').length;
    const images = [...new Set(deps.map((d) => d.image).filter(Boolean) as string[])]; if (images.length) report.scanned.images = images;
    allDeps = deps;
    if (deps.length) {
      try {
        const r = await checkOsv(fetcher, deps);
        report.learned.advisoriesChecked = r.checked; findings.push(...r.findings);
        toBlock = r.malicious.filter(({ dep }) => dep.ecosystem === 'npm' || dep.ecosystem === 'PyPI').map(({ dep, vuln }) => ({ ecosystem: dep.ecosystem as 'npm' | 'PyPI', name: dep.name, versions: maliciousVersions(vuln, dep.name), refs: [vuln.id] }));
      } catch (e) { feedError('OSV vulnerability and malware database', e); }
    }
  }
  const needKev = on.exploited && (sc.software?.length || findings.some((f) => f.kind === 'vulnerable_package'));
  if (needKev) {
    try {
      const kev: KevEntry[] = await fetchKev(fetcher); report.learned.kevEntries = kev.length;
      if (sc.software?.length) findings.push(...matchKev(kev, sc.software));
      escalateExploited(findings, kev);
    } catch (e) { feedError('CISA known exploited vulnerabilities', e); }
  }
  if (on.agent_configs) {
    const r = scanAgentConfigs(root, config); report.scanned.agentConfigs = r.scanned; findings.push(...r.findings);
  }
  const listed: string[] = [];
  for (const d of sc.domains || []) {
    report.scanned.domains++;
    if (on.email) findings.push(...await checkEmailAuth(d, dns));
    if (on.lookalikes) { const r = await checkLookalikes(d, dns, sc.domains); report.scanned.lookalikesTried += r.tried; findings.push(...r.findings); listed.push(...r.listed); }
  }
  // Never claim a block that did not happen.
  if (sc.block_malicious === false) for (const f of findings) if (f.action === 'blocked') f.action = 'alerted';
  findings.sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.kind.localeCompare(b.kind));

  // act
  const dir = join(root, '.archrig', 'watch'); mkdirSync(dir, { recursive: true });
  if (sc.block_malicious !== false && toBlock.length) writeFileSync(blocklistPath(root), JSON.stringify(mergeBlocklist(loadBlocklist(root), toBlock), null, 2));
  if (listed.length) writeFileSync(join(dir, 'lookalike-domains.txt'), [...new Set(listed)].join('\n') + '\n');
  writeFileSync(join(dir, 'report.json'), JSON.stringify(report, null, 2));
  if (opts.gitlab) writeGitlabReports(root, report, allDeps);
  const ledger = new AuditLedger(ledgerPath(root, config.ledger?.path));
  for (const f of findings) ledger.append('watch_finding', { kind: f.kind, severity: f.severity, subject: f.subject, action: f.action, refs: f.refs });
  ledger.append('watch_run', { findings: findings.length, critical: findings.filter((f) => f.severity === 'critical').length, dependencies: report.scanned.dependencies, domains: report.scanned.domains });
  return report;
}

/** Exit code for CI and schedulers: 2 critical, 1 high, 0 otherwise. */
export function exitCode(r: WatchReport): number {
  if (r.findings.some((f) => f.severity === 'critical')) return 2;
  if (r.findings.some((f) => f.severity === 'high')) return 1;
  // An incomplete scan is not a clean scan: a feed that could not be read fails CI.
  if (r.findings.some((f) => f.kind === 'feed_error' || f.kind === 'scan_error')) return 1;
  return 0;
}
