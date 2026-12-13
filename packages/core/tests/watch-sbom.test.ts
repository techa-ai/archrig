// Watch: SBOMs (containers and Java), more lockfiles, CVSS scoring, exploited escalation, GitLab reports.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { purlToDependency, readSbom, readMoreLockfiles } from '../src/watch/sbom.js';
import { cvss3, escalateExploited } from '../src/watch/feeds.js';
import { runWatch, type Fetcher } from '../src/watch/index.js';
import { loadConfig } from '../src/policy/loader.js';

describe('purl to OSV', () => {
  it('maps OS packages to the distro ecosystem', () => {
    expect(purlToDependency('pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&upstream=openssl&distro=debian-12', 's')).toMatchObject({ ecosystem: 'Debian:12', name: 'openssl', version: '3.0.11-1~deb12u1', os: true });
    expect(purlToDependency('pkg:deb/ubuntu/curl@7.81.0-1ubuntu1.15?distro=ubuntu-22.04', 's')).toMatchObject({ ecosystem: 'Ubuntu:22.04:LTS' });
    expect(purlToDependency('pkg:deb/ubuntu/curl@8.5.0?distro=ubuntu-23.10', 's')).toMatchObject({ ecosystem: 'Ubuntu:23.10' });
    expect(purlToDependency('pkg:apk/alpine/busybox@1.36.1-r15?distro=alpine-3.19.1', 's')).toMatchObject({ ecosystem: 'Alpine:v3.19' });
    expect(purlToDependency('pkg:rpm/redhat/bash@5.1.8-6.el9', 's')).toMatchObject({ ecosystem: 'unsupported' });
  });
  it('passes language packages to OSV as purls', () => {
    expect(purlToDependency('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar', 's')).toMatchObject({ ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core', purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' });
    expect(purlToDependency('pkg:npm/%40scope/pkg@1.0.0', 's')).toMatchObject({ ecosystem: 'npm', name: '@scope/pkg' });
    expect(purlToDependency('pkg:golang/github.com/gin-gonic/gin@v1.9.0', 's')).toMatchObject({ ecosystem: 'Go', name: 'github.com/gin-gonic/gin' });
  });
});

describe('SBOM and lockfile readers', () => {
  let root: string;
  beforeEach(() => { root = mkdtempSync(join(tmpdir(), 'archrig-sbom-')); });
  afterEach(() => rmSync(root, { recursive: true, force: true }));
  it('reads CycloneDX with nested components and the image name', () => {
    writeFileSync(join(root, 'img.cdx.json'), JSON.stringify({ bomFormat: 'CycloneDX', metadata: { component: { type: 'container', name: 'reg/equities', version: '2.0' } },
      components: [{ purl: 'pkg:maven/a/b@1', components: [{ purl: 'pkg:maven/c/d@2' }] }, { name: 'no purl' }] }));
    const d = readSbom(join(root, 'img.cdx.json'), root);
    expect(d.map((x) => x.name)).toEqual(['a:b', 'c:d']); expect(d[0].image).toBe('reg/equities:2.0');
  });
  it('reads SPDX purls', () => {
    writeFileSync(join(root, 'x.spdx.json'), JSON.stringify({ spdxVersion: 'SPDX-2.3', name: 'reg/futures:1', packages: [{ externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:pypi/django@3.2.0' }] }] }));
    expect(readSbom(join(root, 'x.spdx.json'), root)[0]).toMatchObject({ ecosystem: 'PyPI', name: 'django', image: 'reg/futures:1' });
  });
  it('reads gradle.lockfile and go.sum', () => {
    writeFileSync(join(root, 'gradle.lockfile'), '# comment\norg.springframework:spring-core:5.3.0=compileClasspath,runtimeClasspath\nempty=\n');
    writeFileSync(join(root, 'go.sum'), 'github.com/x/y v1.2.3 h1:abc=\ngithub.com/x/y v1.2.3/go.mod h1:def=\n');
    const d = readMoreLockfiles(root);
    expect(d).toEqual(expect.arrayContaining([expect.objectContaining({ ecosystem: 'Maven', name: 'org.springframework:spring-core', version: '5.3.0' }), expect.objectContaining({ ecosystem: 'Go', name: 'github.com/x/y', version: 'v1.2.3' })]));
  });
});

describe('severity', () => {
  it('computes CVSS 3.1 base scores', () => {
    expect(cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')).toBe(10);
    expect(cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    expect(cvss3('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N')).toBe(5.9);
    expect(cvss3('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')).toBe(7.8);
    expect(cvss3('not a vector')).toBeUndefined();
  });
  it('raises a flaw on the CISA exploited list to critical', () => {
    const f = [{ kind: 'vulnerable_package' as const, severity: 'medium' as const, subject: 'x@1', detail: 'd.', refs: ['GHSA-1', 'CVE-2021-44228'], action: 'alerted' as const }];
    expect(escalateExploited(f, [{ cveID: 'CVE-2021-44228', vendorProject: 'Apache', product: 'Log4j2', vulnerabilityName: '', dateAdded: '2021-12-10' }])).toBe(1);
    expect(f[0].severity).toBe('critical'); expect(f[0].detail).toMatch(/Being exploited now: CVE-2021-44228/);
  });
});

describe('GitLab security reports', () => {
  let root: string;
  beforeEach(() => { root = mkdtempSync(join(tmpdir(), 'archrig-gl-')); writeFileSync(join(root, 'archrig.yaml'), 'org:\n  name: t\n'); });
  afterEach(() => rmSync(root, { recursive: true, force: true }));
  it('writes dependency and container reports from an image SBOM', async () => {
    writeFileSync(join(root, 'image.cdx.json'), JSON.stringify({ bomFormat: 'CycloneDX', metadata: { component: { type: 'container', name: 'reg/futures-api', version: '1' } },
      components: [{ purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' }, { purl: 'pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=debian-12' }] }));
    const fetcher: Fetcher = async (url, init) => {
      const ok = (j: unknown) => ({ ok: true, status: 200, json: async () => j });
      if (url.endsWith('/querybatch')) { const q = JSON.parse(init!.body!).queries; return ok({ results: q.map((x: any) => ({ vulns: [{ id: x.package.purl ? 'GHSA-jfh8-c2jp-5v3q' : 'DEBIAN-CVE-2023-5363' }] })) }); }
      if (url.includes('GHSA-jfh8')) return ok({ id: 'GHSA-jfh8-c2jp-5v3q', aliases: ['CVE-2021-44228'], database_specific: { severity: 'CRITICAL' } });
      if (url.includes('DEBIAN-CVE')) return ok({ id: 'DEBIAN-CVE-2023-5363', upstream: ['CVE-2023-5363'], severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' }] });
      if (url.includes('known_exploited')) return ok({ vulnerabilities: [{ cveID: 'CVE-2021-44228', vendorProject: 'Apache', product: 'Log4j2', vulnerabilityName: '', dateAdded: '2021-12-10' }] });
      return { ok: false, status: 404, json: async () => ({}) };
    };
    const r = await runWatch(root, loadConfig(join(root, 'archrig.yaml'), root), { fetcher, dns: { txt: async () => [], mx: async () => [], a: async () => [] } }, { gitlab: true });
    expect(r.findings.find((f) => f.subject.startsWith('openssl'))!.severity).toBe('high');
    expect(r.findings.find((f) => f.subject.includes('log4j'))!.detail).toMatch(/Being exploited now/);
    const dep = JSON.parse(readFileSync(join(root, 'gl-dependency-scanning-report.json'), 'utf-8'));
    const con = JSON.parse(readFileSync(join(root, 'gl-container-scanning-report.json'), 'utf-8'));
    expect(dep.version).toMatch(/^15\./); expect(dep.scan.type).toBe('dependency_scanning');
    expect(dep.vulnerabilities[0]).toMatchObject({ severity: 'Critical', location: { file: 'image.cdx.json', dependency: { package: { name: 'org.apache.logging.log4j:log4j-core' }, version: '2.14.1' } } });
    expect(dep.vulnerabilities.map((v: any) => v.identifiers[0].name)).toContain('CVE-2021-44228');
    expect(con.vulnerabilities[0]).toMatchObject({ severity: 'High', location: { image: 'reg/futures-api:1', operating_system: 'debian 12' } });
  });
});
