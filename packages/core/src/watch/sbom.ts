// SBOMs and more lockfiles. An SBOM lists every component in a build or a container image,
// including Java libraries and the operating system packages of the base image. Syft, Trivy and the
// CycloneDX Maven and Gradle plugins all write one, so Watch reads SBOMs instead of guessing.
//   syft <image> -o cyclonedx-json > image.cdx.json
//   mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom   (target/bom.json)

import { readFileSync, readdirSync, statSync } from 'fs';
import { join, relative } from 'path';
import type { Dependency } from './types.js';

const SKIP = new Set(['node_modules', '.git', 'dist', '.next', 'venv', '.venv', '__pycache__']);
function walk(root: string, match: (n: string) => boolean, depth = 5, dir = root, out: string[] = []): string[] {
  if (depth < 0) return out;
  let names: string[] = []; try { names = readdirSync(dir); } catch { return out; }
  for (const n of names) {
    if (SKIP.has(n)) continue;
    const p = join(dir, n); let st; try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) walk(root, match, depth - 1, p, out); else if (match(n)) out.push(p);
  }
  return out;
}

export const isSbomName = (n: string) => /\.(cdx|spdx)\.json$/i.test(n) || /^(bom|sbom)(\.[\w-]+)?\.json$/i.test(n);

/** OS package purls need the distro to pick the OSV ecosystem; language purls OSV reads directly. */
export function purlToDependency(purl: string, source: string, image?: string): Dependency | undefined {
  const m = purl.match(/^pkg:([a-z0-9.+-]+)\/(.+?)@([^?#]+)(?:\?([^#]*))?/i);
  if (!m) return undefined;
  const type = m[1].toLowerCase(); const path = decodeURIComponent(m[2]); const version = decodeURIComponent(m[3]);
  const q = new URLSearchParams(m[4] || '');
  const name = path.split('/').pop()!;
  const base = { name, version, source, image };
  if (type === 'deb' || type === 'apk') {
    const distro = (q.get('distro') || '').toLowerCase();
    const ns = path.split('/')[0].toLowerCase();
    let eco: string | undefined;
    const ver = distro.replace(/^[a-z]+-/, '');
    if (type === 'deb' && (ns === 'debian' || distro.startsWith('debian'))) { const major = ver.split('.')[0]; if (major) eco = `Debian:${major}`; }
    else if (type === 'deb' && (ns === 'ubuntu' || distro.startsWith('ubuntu'))) { const mm = ver.match(/^(\d+\.\d+)/)?.[1]; if (mm) eco = `Ubuntu:${mm}${/^\d*[02468]\.04$/.test(mm) ? ':LTS' : ''}`; }
    else if (type === 'apk' && (ns === 'alpine' || distro.startsWith('alpine'))) { const mm = ver.match(/^(\d+\.\d+)/)?.[1]; if (mm) eco = `Alpine:v${mm}`; }
    else if (type === 'apk' && ns === 'wolfi') eco = 'Wolfi';
    else if (type === 'apk' && ns === 'chainguard') eco = 'Chainguard';
    if (!eco) return { ...base, ecosystem: 'unsupported', os: true };
    // purl names for deb can carry the source package in a qualifier; OSV keys Debian on source packages.
    return { ...base, ecosystem: eco, name: type === 'deb' && q.get('upstream') ? q.get('upstream')!.split('@')[0] : name, os: true };
  }
  if (type === 'rpm') return { ...base, ecosystem: 'unsupported', os: true }; // Red Hat needs CPE mapping; listed as not checked
  const known: Record<string, string> = { maven: 'Maven', npm: 'npm', pypi: 'PyPI', golang: 'Go', nuget: 'NuGet', gem: 'RubyGems', cargo: 'crates.io', composer: 'Packagist', hex: 'Hex', pub: 'Pub' };
  if (!known[type]) return { ...base, ecosystem: 'unsupported' };
  const clean = purl.replace(/[?#].*$/, '');
  const fullName = type === 'maven' ? path.replace('/', ':') : type === 'npm' || type === 'golang' ? path : name;
  return { ...base, ecosystem: known[type], name: fullName, purl: clean };
}

export function readSbom(file: string, root: string, unreadable: string[] = []): Dependency[] {
  const src = relative(root, file) || file;
  let j: any; try { j = JSON.parse(readFileSync(file, 'utf-8')); } catch { unreadable.push(src); return []; }
  const out: Dependency[] = [];
  if (j.bomFormat === 'CycloneDX' || Array.isArray(j.components)) {
    const image = j.metadata?.component?.type === 'container' ? `${j.metadata.component.name}${j.metadata.component.version ? ':' + j.metadata.component.version : ''}` : undefined;
    const rec = (cs: any[]) => { for (const c of cs || []) { if (c.purl) { const d = purlToDependency(c.purl, src, image); if (d) out.push(d); } if (c.components) rec(c.components); } };
    rec(j.components);
  } else if (j.spdxVersion) {
    const image = j.name && /:|\//.test(j.name) ? j.name : undefined;
    for (const p of j.packages || []) for (const r of p.externalRefs || []) if (r.referenceType === 'purl') { const d = purlToDependency(r.referenceLocator, src, image); if (d) out.push(d); }
  }
  return out;
}

export function findSboms(root: string): string[] { return walk(root, isSbomName); }

/** gradle.lockfile and go.sum: both list every resolved dependency, transitive ones included. */
export function readMoreLockfiles(root: string): Dependency[] {
  const out: Dependency[] = [];
  for (const f of walk(root, (n) => n === 'gradle.lockfile' || n === 'buildscript-gradle.lockfile')) {
    const src = relative(root, f);
    for (const line of readFileSync(f, 'utf-8').split('\n')) {
      const m = line.match(/^([\w.-]+):([\w.-]+):([\w.+-]+)=/);
      if (m) out.push({ ecosystem: 'Maven', name: `${m[1]}:${m[2]}`, version: m[3], source: src });
    }
  }
  for (const f of walk(root, (n) => n === 'go.sum')) {
    const src = relative(root, f);
    for (const line of readFileSync(f, 'utf-8').split('\n')) {
      const m = line.match(/^(\S+) (v[^\s/]+?)(\/go\.mod)? h1:/);
      if (m) out.push({ ecosystem: 'Go', name: m[1], version: m[2], source: src });
    }
  }
  return out;
}

