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

interface OsvVuln { id: string; summary?: string; aliases?: string[]; database_specific?: { severity?: string }; affected?: Array<{ package?: { name?: string; ecosystem?: string }; versions?: string[]; ranges?: unknown[] }> }

/** Look every dependency up in OSV. Malware entries (MAL-) are critical and get blocked. */
export async function checkOsv(fetcher: Fetcher, deps: Dependency[], maxDetails = 60): Promise<{ findings: WatchFinding[]; malicious: Array<{ dep: Dependency; vuln: OsvVuln }>; checked: number }> {
  const findings: WatchFinding[] = []; const malicious: Array<{ dep: Dependency; vuln: OsvVuln }> = [];
  const hits: Array<{ dep: Dependency; ids: string[] }> = [];
  for (let i = 0; i < deps.length; i += 1000) {
    const chunk = deps.slice(i, i + 1000);
    const r = await fetcher(OSV_BATCH_URL, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: chunk.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })) }) });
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
        detail: `Listed as malware${v.summary ? ': ' + v.summary : ''}. Found in ${h.dep.source}.`, refs: [id, ...(v.aliases || [])].slice(0, 5),
        action: 'blocked', fix: 'Remove it, rotate any keys on machines that installed it, and reinstall from a clean lockfile.' });
    }
    const rest = h.ids.filter((id) => !id.startsWith('MAL-'));
    if (rest.length) {
      const sev = await worstSeverity(rest, detail);
      findings.push({ kind: 'vulnerable_package', severity: sev, subject: `${h.dep.name}@${h.dep.version}`,
        detail: `${rest.length} published vulnerabilit${rest.length > 1 ? 'ies' : 'y'}. Found in ${h.dep.source}.`, refs: rest.slice(0, 5),
        action: 'alerted', fix: 'Update to a fixed version.' });
    }
  }
  return { findings, malicious, checked: deps.length };
}

async function worstSeverity(ids: string[], detail: (id: string) => Promise<OsvVuln>): Promise<'critical' | 'high' | 'medium' | 'low'> {
  const rank = { CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1 } as Record<string, number>;
  let best = 0;
  for (const id of ids.slice(0, 5)) { const s = (await detail(id)).database_specific?.severity?.toUpperCase(); if (s && rank[s] > best) best = rank[s]; }
  return best >= 4 ? 'critical' : best === 3 ? 'high' : best === 1 ? 'low' : 'medium';
}

/** Versions an OSV malware entry names for this package; '*' when it names none (the whole package). */
export function maliciousVersions(v: { affected?: Array<{ package?: { name?: string }; versions?: string[] }> }, name: string): string[] | '*' {
  const vs = (v.affected || []).filter((a) => !a.package?.name || a.package.name === name).flatMap((a) => a.versions || []);
  return vs.length ? [...new Set(vs)] : '*';
}
