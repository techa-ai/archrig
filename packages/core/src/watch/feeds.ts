// Public threat feeds. No account, no key, no telemetry: Watch only downloads public data,
// and sends OSV the names and versions of your dependencies (nothing else) to look them up.

import type { Dependency, Fetcher, SoftwareItem, WatchFinding } from './types.js';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
export const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns/';

export interface KevEntry {
  cveID: string; vendorProject: string; product: string; vulnerabilityName: string;
  dateAdded: string; dueDate?: string; requiredAction?: string; knownRansomwareCampaignUse?: string;
}

export async function fetchKev(fetcher: Fetcher): Promise<KevEntry[]> {
  const r = await fetcher(KEV_URL);
  if (!r.ok) throw new Error(`CISA KEV feed returned ${r.status}`);
  const j = await r.json();
  if (!Array.isArray(j?.vulnerabilities)) throw new Error('CISA KEV feed had no vulnerabilities list');
  return j.vulnerabilities as KevEntry[];
}

const firstSentence = (s?: string) => (s || '').split(/(?<=\.)\s|,\s*ensuring/)[0].trim().slice(0, 160);
const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();

/** Software you run that attackers are exploiting now. Matches vendor and product by words. */
export function matchKev(kev: KevEntry[], software: SoftwareItem[]): WatchFinding[] {
  const out: WatchFinding[] = [];
  for (const item of software) {
    const v = norm(item.vendor), p = norm(item.product);
    if (!v || !p) continue;
    const hits = kev.filter((k) => norm(k.vendorProject).includes(v) && (norm(k.product).includes(p) || p.includes(norm(k.product))));
    if (!hits.length) continue;
    hits.sort((a, b) => b.dateAdded.localeCompare(a.dateAdded));
    const ransomware = hits.some((h) => h.knownRansomwareCampaignUse === 'Known');
    out.push({
      kind: 'exploited_software', severity: 'critical', subject: `${item.vendor} ${item.product}`,
      detail: `${hits.length} flaw${hits.length > 1 ? 's' : ''} in this product ${hits.length > 1 ? 'are' : 'is'} being exploited now, newest added ${hits[0].dateAdded}${ransomware ? ', used in ransomware' : ''}.`,
      refs: hits.slice(0, 10).map((h) => h.cveID), action: 'alerted',
      fix: firstSentence(hits[0].requiredAction) || 'Apply the vendor update or mitigation.',
    });
  }
  return out;
}

interface OsvVuln { id: string; summary?: string; aliases?: string[]; upstream?: string[]; severity?: Array<{ type: string; score: string }>; database_specific?: { severity?: string }; affected?: Array<{ package?: { name?: string; ecosystem?: string }; versions?: string[]; ranges?: unknown[] }> }

/** Look every dependency up in OSV. Malware entries (MAL-) are critical and get blocked. */
export async function checkOsv(fetcher: Fetcher, deps: Dependency[], maxDetails = 60): Promise<{ findings: WatchFinding[]; malicious: Array<{ dep: Dependency; vuln: OsvVuln }>; checked: number }> {
  const findings: WatchFinding[] = []; const malicious: Array<{ dep: Dependency; vuln: OsvVuln }> = [];
  const hits: Array<{ dep: Dependency; ids: string[] }> = [];
  for (let i = 0; i < deps.length; i += 1000) {
    const chunk = deps.slice(i, i + 1000);
    const r = await fetcher(OSV_BATCH_URL, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: chunk.map((d) => d.purl ? { package: { purl: d.purl } } : { package: { name: d.name, ecosystem: d.ecosystem }, version: d.version }) }) });
    if (!r.ok) throw new Error(`OSV returned ${r.status}`);
    const j = await r.json();
    (j.results || []).forEach((res: { vulns?: Array<{ id: string }> }, k: number) => {
      const ids = (res.vulns || []).map((v) => v.id);
      if (ids.length) hits.push({ dep: chunk[k], ids });
    });
  }
  let details = 0;
  const cache = new Map<string, OsvVuln>();
  const detail = async (id: string): Promise<OsvVuln> => {
    if (cache.has(id)) return cache.get(id)!;
    if (details >= maxDetails && !id.startsWith('MAL-')) return { id };
    details++;
    const r = await fetcher(OSV_VULN_URL + encodeURIComponent(id));
    const v: OsvVuln = r.ok ? await r.json() : { id };
    cache.set(id, v); return v;
  };
  for (const h of hits) {
    const mal = h.ids.filter((id) => id.startsWith('MAL-'));
    for (const id of mal) {
      const v = await detail(id);
      malicious.push({ dep: h.dep, vuln: v });
      findings.push({ kind: 'malicious_package', severity: 'critical', subject: `${h.dep.name}@${h.dep.version}`,
        detail: `Listed as malware${v.summary ? ': ' + v.summary : ''}. Found in ${h.dep.image ? 'image ' + h.dep.image + ' (' + h.dep.source + ')' : h.dep.source}.`, refs: [id, ...(v.aliases || [])].slice(0, 5),
        action: h.dep.ecosystem === 'npm' || h.dep.ecosystem === 'PyPI' ? 'blocked' : 'alerted', fix: 'Remove it, rotate any keys on machines that installed it, and reinstall from a clean lockfile.' });
    }
    const rest = h.ids.filter((id) => !id.startsWith('MAL-'));
    if (rest.length) {
      const sev = await worstSeverity(rest, detail);
      for (const id of rest.slice(0, 8)) { const v = cache.get(id); if (v) for (const a of [...(v.aliases || []), ...(v.upstream || [])]) if (/^CVE-/.test(a) && !rest.includes(a)) rest.push(a); }
      findings.push({ kind: 'vulnerable_package', severity: sev, subject: `${h.dep.name}@${h.dep.version}`,
        detail: `${rest.length} published vulnerabilit${rest.length > 1 ? 'ies' : 'y'}. Found in ${h.dep.image ? 'image ' + h.dep.image + ' (' + h.dep.source + ')' : h.dep.source}.`, refs: rest.slice(0, 50),
        action: 'alerted', fix: 'Update to a fixed version.' });
    }
  }
  return { findings, malicious, checked: deps.length };
}

/** CVSS 3.x base score from a vector string, per the FIRST 3.1 specification. */
export function cvss3(vector: string): number | undefined {
  const m: Record<string, string> = {};
  for (const part of vector.split('/')) { const [k, v] = part.split(':'); if (k && v) m[k] = v; }
  if (!/^CVSS:3/.test(vector) || !m.AV || !m.S) return undefined;
  const changed = m.S === 'C';
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV], AC = { L: 0.77, H: 0.44 }[m.AC];
  const PR = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[m.PR], UI = { N: 0.85, R: 0.62 }[m.UI];
  const cia = (x: string) => ({ H: 0.56, L: 0.22, N: 0 } as Record<string, number>)[x];
  const C = cia(m.C), I = cia(m.I), A = cia(m.A);
  if ([AV, AC, PR, UI, C, I, A].some((x) => x === undefined)) return undefined;
  const iss = 1 - (1 - C!) * (1 - I!) * (1 - A!);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  if (impact <= 0) return 0;
  const expl = 8.22 * AV! * AC! * PR! * UI!;
  const up = (x: number) => { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };
  return up(Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10));
}

const fromScore = (n: number) => n >= 9 ? 4 : n >= 7 ? 3 : n >= 4 ? 2 : n > 0 ? 1 : 0;

async function worstSeverity(ids: string[], detail: (id: string) => Promise<OsvVuln>): Promise<'critical' | 'high' | 'medium' | 'low'> {
  const rank = { CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1 } as Record<string, number>;
  let best = 0;
  for (const id of ids.slice(0, 40)) {
    const v = await detail(id);
    const s = v.database_specific?.severity?.toUpperCase(); if (s && rank[s] > best) best = rank[s];
    for (const sv of v.severity || []) { const n = sv.type === 'CVSS_V3' ? cvss3(sv.score) : undefined; if (n !== undefined && fromScore(n) > best) best = fromScore(n); }
  }
  return best >= 4 ? 'critical' : best === 3 ? 'high' : best === 1 ? 'low' : 'medium';
}

/** Raise any package finding whose CVEs are on the CISA exploited list to critical. */
export function escalateExploited(findings: WatchFinding[], kev: KevEntry[]): number {
  const exploited = new Set(kev.map((k) => k.cveID)); let n = 0;
  for (const f of findings) {
    if (f.kind !== 'vulnerable_package') continue;
    const cves = [...new Set(f.refs.join(' ').match(/CVE-\d{4}-\d+/g) || [])].filter((c) => exploited.has(c));
    if (!cves.length) continue;
    f.severity = 'critical'; f.detail += ` Being exploited now: ${cves.slice(0, 3).join(', ')} (CISA).`; n++;
  }
  return n;
}

/** Versions an OSV malware entry names for this package; '*' when it names none (the whole package). */
export function maliciousVersions(v: { affected?: Array<{ package?: { name?: string }; versions?: string[] }> }, name: string): string[] | '*' {
  const vs = (v.affected || []).filter((a) => !a.package?.name || a.package.name === name).flatMap((a) => a.versions || []);
  return vs.length ? [...new Set(vs)] : '*';
}
