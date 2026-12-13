import { loadConfig } from '../../policy/loader.js';
import { findConfig, findRepoRoot, flag } from '../util.js';
import { dirname, resolve } from 'path';
import { runWatch, exitCode, type WatchReport } from '../../watch/index.js';

const ICON: Record<string, string> = { critical: 'CRITICAL', high: 'HIGH    ', medium: 'MEDIUM  ', low: 'LOW     ' };

function print(r: WatchReport): void {
  console.log(`ArchRig Watch  ${r.ranAt}`);
  console.log(`Learned: ${r.learned.kevEntries} exploited flaws (CISA), ${r.learned.advisoriesChecked} dependencies looked up (OSV)${r.learned.feedErrors ? `, ${r.learned.feedErrors} feed errors` : ''}`);
  if (r.scanned.images?.length) console.log(`Images: ${r.scanned.images.join(', ')}`);
  console.log(`Scanned: ${r.scanned.dependencies} dependencies${r.scanned.notChecked ? ` (${r.scanned.notChecked} more not checkable yet, such as Red Hat RPMs)` : ''}, ${r.scanned.agentConfigs} AI tool settings files, ${r.scanned.domains} domains, ${r.scanned.lookalikesTried} lookalike domains`);
  if (!r.findings.length) { console.log('\nNothing found.'); return; }
  console.log('');
  for (const f of r.findings) {
    console.log(`${ICON[f.severity]} ${f.subject}  [${f.action}]`);
    console.log(`         ${f.detail}${f.refs.length ? '  ' + f.refs.join(', ') : ''}`);
    if (f.fix) console.log(`         Fix: ${f.fix}`);
  }
  const blocked = r.findings.filter((f) => f.action === 'blocked').length, listed = r.findings.filter((f) => f.action === 'listed').length;
  if (blocked) console.log(`\n${blocked} malicious package${blocked > 1 ? 's' : ''} added to .archrig/watch/blocklist.json; installs are now blocked wherever ArchRig checks commands (Claude Code hook, MCP proxy, gateway).`);
  if (listed) console.log(`${listed} lookalike domain${listed > 1 ? 's' : ''} written to .archrig/watch/lookalike-domains.txt for your email filter.`);
}

function parseEvery(s: string): number {
  const m = s.match(/^(\d+)(m|h)?$/);
  if (!m) throw new Error(`--every takes minutes or hours, for example 30m or 6h, not ${s}`);
  const ms = Number(m[1]) * (m[2] === 'h' ? 3_600_000 : 60_000);
  if (ms < 5 * 60_000) throw new Error('--every must be at least 5m, to be fair to the public feeds');
  return ms;
}

export async function run(args: string[]): Promise<void> {
  const configPath = findConfig();
  const root = findRepoRoot(dirname(resolve(configPath)));
  const config = loadConfig(configPath, root);
  const sc: any = ((config.watch as any) ||= {}).screener ||= {};
  const domain = flag(args, 'domain');
  if (domain) sc.domains = [...new Set([...(sc.domains || []), domain])];
  const json = args.includes('--json');
  const gitlab = args.includes('--gitlab-report');
  for (let i = 0; i < args.length; i++) if (args[i] === '--sbom' && args[i + 1]) sc.sboms = [...(sc.sboms || []), args[++i]]; else if (args[i].startsWith('--sbom=')) sc.sboms = [...(sc.sboms || []), args[i].slice(7)];
  const every = flag(args, 'every');

  const once = async () => {
    const r = await runWatch(root, config, {}, { gitlab });
    if (json) console.log(JSON.stringify(r, null, 2)); else print(r);
    return exitCode(r);
  };
  if (!every) { process.exitCode = await once(); return; }
  const ms = parseEvery(every);
  for (;;) {
    try { await once(); } catch (e) { console.error(`Watch run failed: ${(e as Error).message}`); }
    await new Promise((res) => setTimeout(res, ms));
  }
}
