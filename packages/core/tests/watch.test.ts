// ArchRig Watch: learn from feeds, scan, act. Feeds and DNS are stand ins, so the tests run offline.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, readFileSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { runWatch, exitCode, lookalikes, installSpecs, checkInstall, type Fetcher, type Resolver } from '../src/watch/index.js';
import { checkEmailAuth } from '../src/watch/domains.js';
import { matchKev } from '../src/watch/feeds.js';
import { loadConfig } from '../src/policy/loader.js';
import { evaluateToolCall } from '../src/runtime/firewall.js';

const KEV = { vulnerabilities: [
  { cveID: 'CVE-2026-1001', vendorProject: 'Microsoft', product: 'Exchange Server', vulnerabilityName: 'x', dateAdded: '2026-12-01', requiredAction: 'Apply updates per vendor instructions.', knownRansomwareCampaignUse: 'Known' },
  { cveID: 'CVE-2025-2002', vendorProject: 'Fortinet', product: 'FortiOS', vulnerabilityName: 'y', dateAdded: '2025-06-01' },
] };

function fakeFetcher(log: string[] = []): Fetcher {
  return async (url, init) => {
    log.push(url);
    const ok = (j: unknown) => ({ ok: true, status: 200, json: async () => j });
    if (url.includes('known_exploited')) return ok(KEV);
    if (url.endsWith('/querybatch')) {
      const q = JSON.parse(init!.body!).queries as Array<{ package: { name: string }; version: string }>;
      return ok({ results: q.map((x) => x.package.name === 'nx' && x.version === '20.9.0' ? { vulns: [{ id: 'MAL-2025-1234' }] }
        : x.package.name === 'lodash' ? { vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }] } : {}) });
    }
    if (url.includes('/vulns/MAL-2025-1234')) return ok({ id: 'MAL-2025-1234', summary: 'Malicious code in nx (npm)', affected: [{ package: { name: 'nx', ecosystem: 'npm' }, versions: ['20.9.0', '21.5.0'] }] });
    if (url.includes('/vulns/GHSA')) return ok({ id: 'GHSA-aaaa-bbbb-cccc', database_specific: { severity: 'HIGH' } });
    return { ok: false, status: 404, json: async () => ({}) };
  };
}

function fakeDns(records: Record<string, { txt?: string[]; mx?: string[]; a?: string[] }>): Resolver {
  const get = (n: string, k: 'txt' | 'mx' | 'a') => { const v = records[n]?.[k]; if (!v) throw new Error('ENOTFOUND'); return v; };
  return { txt: async (n) => get(n, 'txt'), mx: async (n) => get(n, 'mx'), a: async (n) => get(n, 'a') };
}

describe('ArchRig Watch', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'archrig-watch-'));
    writeFileSync(join(root, 'archrig.yaml'), `org:\n  name: t\nwatch:\n  screener:\n    domains: [acme.com.au]\n    software:\n      - { vendor: Microsoft, product: Exchange Server }\n      - { vendor: Atlassian, product: Jira }\n`);
    writeFileSync(join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app' }, 'node_modules/nx': { version: '20.9.0' }, 'node_modules/lodash': { version: '4.17.20' }, 'node_modules/left-pad': { version: '1.3.0' } } }));
    writeFileSync(join(root, 'requirements.txt'), 'requests==2.31.0\n# comment\nflask>=2\n');
    mkdirSync(join(root, '.cursor'));
    writeFileSync(join(root, '.cursor', 'mcp.json'), JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: 'ghp_' + 'a'.repeat(36) } } } }));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  const dns = fakeDns({
    'acme.com.au': { txt: ['v=spf1 include:_spf.google.com ~all'] },
    '_dmarc.acme.com.au': { txt: ['v=DMARC1; p=none'] },
    'acrne.com.au': { mx: ['mx.evil.example'] },
    'acme.com': { a: ['203.0.113.9'] },
  });

  it('learns, scans and acts in one run', async () => {
    const config = loadConfig(join(root, 'archrig.yaml'), root);
    const r = await runWatch(root, config, { fetcher: fakeFetcher(), dns });
    const kinds = r.findings.map((f) => `${f.kind}:${f.subject}`);
    expect(kinds).toContain('malicious_package:nx@20.9.0');
    expect(kinds).toContain('vulnerable_package:lodash@4.17.20');
    expect(kinds).toContain('exploited_software:Microsoft Exchange Server');
    expect(kinds).not.toContain('exploited_software:Atlassian Jira');
    expect(kinds).toContain('secret_in_agent_config:.cursor/mcp.json');
    expect(kinds).toContain('email_spoofing:acme.com.au');
    expect(kinds).toContain('lookalike_domain:acrne.com.au');
    expect(r.findings[0].severity).toBe('critical');
    expect(r.findings.find((f) => f.subject === 'acrne.com.au')!.severity).toBe('high');   // can receive mail
    expect(r.findings.find((f) => f.subject === 'acme.com')!.severity).toBe('medium');     // website only
    expect(r.scanned.dependencies).toBe(4); // nx, lodash, left-pad, requests (flask unpinned is skipped)
    expect(exitCode(r)).toBe(2);
    // acts: blocklist, lookalike list, ledger
    const bl = JSON.parse(readFileSync(join(root, '.archrig', 'watch', 'blocklist.json'), 'utf-8'));
    expect(bl.packages[0]).toMatchObject({ ecosystem: 'npm', name: 'nx', versions: ['20.9.0', '21.5.0'] });
    expect(readFileSync(join(root, '.archrig', 'watch', 'lookalike-domains.txt'), 'utf-8')).toContain('acrne.com.au');
    const ledger = readFileSync(join(root, '.archrig', 'ledger.jsonl'), 'utf-8');
    expect(ledger).toContain('watch_finding'); expect(ledger).toContain('watch_run');
    expect(ledger).not.toContain('ghp_'); // never the secret value
  });

  it('the firewall then blocks the malicious install for every agent', async () => {
    await runWatch(root, loadConfig(join(root, 'archrig.yaml'), root), { fetcher: fakeFetcher(), dns });
    const config = loadConfig(join(root, 'archrig.yaml'), root);
    const v = (command: string) => evaluateToolCall(config, { agent: 'a', tool: 'Bash', args: { command } });
    expect(v('npm install nx@20.9.0').action).toBe('block');
    expect(v('cd app && pnpm add lodash nx@21.5.0').action).toBe('block');
    expect(v('npm i nx').action).toBe('approve');          // unpinned: a person checks
    expect(v('npm i nx@^20').action).toBe('approve');
    expect(v('npm i nx@20.8.0').controls).not.toContain('AR-WCH-09'); // a safe version is not touched by Watch
    expect(v('npm install left-pad').controls).not.toContain('AR-WCH-09');
  });

  it('a feed that fails is reported, never skipped silently', async () => {
    const down: Fetcher = async () => ({ ok: false, status: 503, json: async () => ({}) });
    const r = await runWatch(root, loadConfig(join(root, 'archrig.yaml'), root), { fetcher: down, dns: fakeDns({}) });
    expect(r.learned.feedErrors).toBe(2);
    expect(r.findings.filter((f) => f.kind === 'feed_error').map((f) => f.subject)).toEqual(expect.arrayContaining(['OSV vulnerability and malware database', 'CISA known exploited vulnerabilities']));
    expect(existsSync(join(root, '.archrig', 'watch', 'blocklist.json'))).toBe(false);
    expect(exitCode(r)).toBe(1); // incomplete is not clean
  });

  it('a lockfile that cannot be parsed is reported and fails the run', async () => {
    mkdirSync(join(root, 'svc'));
    writeFileSync(join(root, 'svc', 'package-lock.json'), '{ broken');
    const r = await runWatch(root, loadConfig(join(root, 'archrig.yaml'), root), { fetcher: fakeFetcher(), dns });
    expect(r.findings.map((f) => `${f.kind}:${f.subject}`)).toContain('scan_error:svc/package-lock.json');
  });

  it('does not report a block when blocking is switched off', async () => {
    writeFileSync(join(root, 'archrig.yaml'), `org:\n  name: t\nwatch:\n  screener:\n    block_malicious: false\n`);
    const r = await runWatch(root, loadConfig(join(root, 'archrig.yaml'), root), { fetcher: fakeFetcher(), dns: fakeDns({}) });
    const nx = r.findings.find((f) => f.kind === 'malicious_package')!;
    expect(nx.action).toBe('alerted');
    expect(existsSync(join(root, '.archrig', 'watch', 'blocklist.json'))).toBe(false);
  });

  it('checks can be switched off', async () => {
    writeFileSync(join(root, 'archrig.yaml'), `org:\n  name: t\nwatch:\n  screener:\n    checks: { packages: false, agent_configs: false }\n`);
    const log: string[] = [];
    const r = await runWatch(root, loadConfig(join(root, 'archrig.yaml'), root), { fetcher: fakeFetcher(log), dns });
    expect(r.findings).toEqual([]); expect(log).toEqual([]); expect(exitCode(r)).toBe(0);
  });
});

describe('Watch building blocks', () => {
  it('reads install commands from npm, pnpm, yarn, npx and pip', () => {
    expect(installSpecs('npm install --save-dev @scope/pkg@1.2.3 other')).toEqual([{ ecosystem: 'npm', name: '@scope/pkg', version: '1.2.3' }, { ecosystem: 'npm', name: 'other', version: undefined }]);
    expect(installSpecs('sudo pip3 install Requests==2.0 -r req.txt')).toEqual([{ ecosystem: 'PyPI', name: 'requests', version: '2.0' }]);
    expect(installSpecs('python -m pip install evil')).toEqual([{ ecosystem: 'PyPI', name: 'evil', version: undefined }]);
    expect(installSpecs('npx -y evil-cli; ls')).toEqual([{ ecosystem: 'npm', name: 'evil-cli', version: undefined }]);
    expect(installSpecs('npm install ./local file:../x')).toEqual([]);
    expect(installSpecs('npm test')).toEqual([]);
  });

  it('a wholly malicious package is blocked at any version', () => {
    const bl = { updated: '', packages: [{ ecosystem: 'npm' as const, name: 'evil-cli', versions: '*' as const, refs: ['MAL-1'] }] };
    expect(checkInstall('npx evil-cli', bl)?.action).toBe('block');
    expect(checkInstall('echo hi && npm i evil-cli@1.0.0', bl)?.action).toBe('block');
    expect(checkInstall('npm i good', bl)).toBeUndefined();
  });

  it('generates likely lookalike domains', () => {
    const l = lookalikes('acme.com.au');
    expect(l).toEqual(expect.arrayContaining(['acme.com', 'acrne.com.au', 'acm.com.au', 'amce.com.au', 'acme-invoice.com.au']));
    expect(l).not.toContain('acme.com.au');
  });

  it('flags missing and weak email spoofing protection', async () => {
    expect((await checkEmailAuth('a.com', fakeDns({}))).map((f) => f.detail)).toEqual([expect.stringMatching(/No SPF/), expect.stringMatching(/No DMARC/)]);
    const good = fakeDns({ 'b.com': { txt: ['v=spf1 -all'] }, '_dmarc.b.com': { txt: ['v=DMARC1; p=reject'] } });
    expect(await checkEmailAuth('b.com', good)).toEqual([]);
    const open = fakeDns({ 'c.com': { txt: ['v=spf1 +all'] }, '_dmarc.c.com': { txt: ['v=DMARC1; p=quarantine'] } });
    expect((await checkEmailAuth('c.com', open))[0].detail).toMatch(/\+all/);
  });

  it('matches exploited software by vendor and product words', () => {
    expect(matchKev(KEV.vulnerabilities, [{ vendor: 'fortinet', product: 'fortios' }])[0].refs).toEqual(['CVE-2025-2002']);
    expect(matchKev(KEV.vulnerabilities, [{ vendor: 'Fortinet', product: 'FortiGate' }])).toEqual([]);
  });
});

describe('report-only rollout', () => {
  it('records what the hook would block and lets it run', async () => {
    const { decideClaudeHook } = await import('../src/hooks/claude.js');
    const root = mkdtempSync(join(tmpdir(), 'archrig-report-'));
    try {
      writeFileSync(join(root, 'archrig.yaml'), 'org:\n  name: t\nenforcement: report\npaths:\n  forbidden: [".env"]\n');
      const config = loadConfig(join(root, 'archrig.yaml'), root);
      const out = decideClaudeHook({ session_id: 's', tool_name: 'Read', tool_input: { file_path: join(root, '.env') }, cwd: root, hook_event_name: 'PreToolUse' } as any, config, root);
      expect(out.hookSpecificOutput.permissionDecision).toBe('allow');
      const ledger = readFileSync(join(root, '.archrig', 'ledger.jsonl'), 'utf-8');
      expect(ledger).toContain('"reportOnly":true'); expect(ledger).toContain('"wouldBe":"deny"');
      writeFileSync(join(root, 'archrig.yaml'), 'org:\n  name: t\npaths:\n  forbidden: [".env"]\n');
      const enforced = decideClaudeHook({ session_id: 's', tool_name: 'Read', tool_input: { file_path: join(root, '.env') }, cwd: root, hook_event_name: 'PreToolUse' } as any, loadConfig(join(root, 'archrig.yaml'), root), root);
      expect(enforced.hookSpecificOutput.permissionDecision).toBe('deny');
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
});
