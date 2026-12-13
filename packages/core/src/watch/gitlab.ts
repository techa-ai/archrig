// GitLab security reports (schema 15), so Watch findings show in merge requests and, on GitLab
// Ultimate, in the Security Dashboard and vulnerability report. Operating system packages of an
// image go to the container scanning report; everything else to the dependency scanning report.

import { writeFileSync } from 'fs';
import { join } from 'path';
import { createHash } from 'crypto';
import type { Dependency, WatchFinding, WatchReport } from './types.js';

const SEV: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const ident = (id: string) => {
  const type = id.startsWith('CVE-') ? 'cve' : id.startsWith('GHSA-') ? 'ghsa' : id.startsWith('MAL-') ? 'osv' : 'osv';
  return { type, name: id, value: id, url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}` };
};
const uuid = (s: string) => { const h = createHash('sha256').update(s).digest('hex'); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`; };

function split(subject: string): { name: string; version: string } {
  const at = subject.lastIndexOf('@');
  return at > 0 ? { name: subject.slice(0, at), version: subject.slice(at + 1) } : { name: subject, version: '' };
}

function scanBlock(type: 'dependency_scanning' | 'container_scanning', ranAt: string) {
  const end = new Date().toISOString().replace(/\.\d+Z$/, '');
  const start = ranAt.replace(/\.\d+Z$/, '');
  const tool = { id: 'archrig-watch', name: 'ArchRig Watch', version: '0.5.0', vendor: { name: 'ArchRig' } };
  return { analyzer: tool, scanner: tool, type, start_time: start, end_time: end, status: 'success' };
}

export function writeGitlabReports(root: string, report: WatchReport, deps: Dependency[]): { dependency: number; container: number } {
  const dep: unknown[] = [], cont: unknown[] = [];
  for (const f of report.findings as WatchFinding[]) {
    if (f.kind !== 'malicious_package' && f.kind !== 'vulnerable_package') continue;
    const { name, version } = split(f.subject);
    const d = deps.find((x) => x.name === name && x.version === version);
    for (const id of f.refs.length ? f.refs : [f.subject]) {
      const base = { id: uuid(`${f.subject}|${id}|${d?.image || d?.source || ''}`), name: f.kind === 'malicious_package' ? `Malicious package ${name}` : `${id} in ${name}`,
        description: f.detail, severity: SEV[f.severity], solution: f.fix, identifiers: [ident(id)], links: [{ url: ident(id).url }] };
      if (d?.os && d.image) cont.push({ ...base, location: { dependency: { package: { name }, version }, operating_system: d.ecosystem.replace(':', ' ').toLowerCase(), image: d.image } });
      else dep.push({ ...base, location: { file: d?.source || 'unknown', dependency: { package: { name }, version } } });
    }
  }
  writeFileSync(join(root, 'gl-dependency-scanning-report.json'), JSON.stringify({ version: '15.0.7', vulnerabilities: dep, scan: scanBlock('dependency_scanning', report.ranAt) }, null, 2));
  writeFileSync(join(root, 'gl-container-scanning-report.json'), JSON.stringify({ version: '15.0.7', vulnerabilities: cont, scan: scanBlock('container_scanning', report.ranAt) }, null, 2));
  return { dependency: dep.length, container: cont.length };
}
