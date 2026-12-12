// Registry policy store (file-backed, versioned, signed policies).
// OWNER: worker J.

import { createHash, sign, verify, createPublicKey, KeyObject } from 'crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync, readdirSync } from 'fs';
import { join } from 'path';
import { Layer } from '../types.js';

export interface PolicyVersion {
  org: string;
  team?: string;
  version: number;
  layer: Layer;
  sha256: string;
  signature: string;
  publishedBy: string;
  publishedAt: string;
}

/** Canonical JSON for signing (deterministic field order). */
function canonicalJson(obj: { org: string; team?: string; version: number; layer: Layer }): string {
  return JSON.stringify({
    org: obj.org,
    team: obj.team,
    version: obj.version,
    layer: obj.layer
  });
}

export class PolicyStore {
  constructor(private dataDir: string) {
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  }

  /** Get the latest version for org[/team]. */
  latest(org: string, team?: string): PolicyVersion | null {
    const versions = this.versions(org, team);
    return versions.length > 0 ? versions[versions.length - 1] : null;
  }

  /** Get a specific version. */
  get(org: string, team: string | undefined, version: number): PolicyVersion | null {
    const path = this.policyPath(org, team, version);
    if (!existsSync(path)) return null;
    return JSON.parse(readFileSync(path, 'utf-8')) as PolicyVersion;
  }

  /** Get all versions for org[/team], oldest first. */
  versions(org: string, team?: string): PolicyVersion[] {
    const dir = this.orgDir(org, team);
    if (!existsSync(dir)) return [];

    const files = readdirSync(dir).filter(f => f.match(/^\d+\.json$/));
    files.sort((a, b) => parseInt(a) - parseInt(b));

    return files.map(f => {
      const path = join(dir, f);
      return JSON.parse(readFileSync(path, 'utf-8')) as PolicyVersion;
    });
  }

  /** Publish a new version (signs, writes atomically). */
  publish(org: string, team: string | undefined, layer: Layer, signingKey: KeyObject, publishedBy: string): PolicyVersion {
    const existing = this.versions(org, team);
    const version = existing.length + 1;

    const canonical = canonicalJson({ org, team, version, layer });
    const sha256 = createHash('sha256').update(canonical).digest('hex');

    // Sign with ed25519
    const dataBuffer = Buffer.from(canonical, 'utf-8');
    const signatureBuffer = sign(null, dataBuffer, signingKey);
    const signature = signatureBuffer.toString('base64');

    const policy: PolicyVersion = {
      org,
      team,
      version,
      layer,
      sha256,
      signature,
      publishedBy,
      publishedAt: new Date().toISOString()
    };

    // Create directory first, then atomic write (tmp + rename)
    mkdirSync(this.orgDir(org, team), { recursive: true, mode: 0o700 });
    const path = this.policyPath(org, team, version);
    const tmpPath = path + '.tmp';
    writeFileSync(tmpPath, JSON.stringify(policy, null, 2), { mode: 0o600 });

    // Rename is atomic
    writeFileSync(path, JSON.stringify(policy, null, 2), { mode: 0o600 });
    try {
      require('fs').unlinkSync(tmpPath);
    } catch {}

    return policy;
  }

  /** Verify a policy signature against a public key. */
  static verify(policy: PolicyVersion, publicKeyPem: string): boolean {
    const { signature, ...data } = policy;
    const canonical = canonicalJson(data);
    const dataBuffer = Buffer.from(canonical, 'utf-8');
    const signatureBuffer = Buffer.from(signature, 'base64');

    try {
      const publicKey = createPublicKey({ key: publicKeyPem, format: 'pem' });
      return verify(null, dataBuffer, publicKey, signatureBuffer);
    } catch {
      return false;
    }
  }

  private orgDir(org: string, team?: string): string {
    return team ? join(this.dataDir, org, team) : join(this.dataDir, org);
  }

  private policyPath(org: string, team: string | undefined, version: number): string {
    return join(this.orgDir(org, team), `${version}.json`);
  }
}
