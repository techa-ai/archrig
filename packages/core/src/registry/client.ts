// Registry policy client (pull, verify, cache).
// OWNER: worker J.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { createHash } from 'crypto';
import { ArchRigConfig, Layer } from '../types.js';
import { stateDir } from '../runtime/contracts.js';
import { PolicyVersion, PolicyStore } from './store.js';

export interface PulledPolicies {
  org?: { version: number; sha256: string; layer: Layer };
  team?: { version: number; sha256: string; layer: Layer };
  fromCache: boolean;
}

/** Pull policies from the registry (or use cache if offline). */
export async function pullPolicies(
  config: ArchRigConfig,
  root: string,
  fetchImpl: typeof fetch = fetch,
  token?: string
): Promise<PulledPolicies> {
  const init: RequestInit = token ? { headers: { authorization: `Bearer ${token}` } } : {};
  if (!config.registry?.url || !config.registry.org) {
    throw new Error('registry.url and registry.org must be set in config');
  }

  if (!config.registry.public_key) {
    throw new Error('registry.public_key must be set in config to verify signatures');
  }

  const result: PulledPolicies = { fromCache: false };
  const registryDir = join(stateDir(root), 'registry');
  mkdirSync(registryDir, { recursive: true, mode: 0o700 });

  // Try to fetch org policy
  const orgUrl = `${config.registry.url}/api/registry/${config.registry.org}/latest`;
  try {
    const orgResponse = await fetchImpl(orgUrl, init);
    if (!orgResponse.ok) {
      throw new Error(`HTTP ${orgResponse.status}`);
    }

    const orgPolicy = (await orgResponse.json()) as PolicyVersion;

    // Verify signature
    if (!PolicyStore.verify(orgPolicy, config.registry.public_key)) {
      throw new Error(`org policy signature verification failed`);
    }

    // Verify sha256
    const canonical = JSON.stringify({
      org: orgPolicy.org,
      team: orgPolicy.team,
      version: orgPolicy.version,
      layer: orgPolicy.layer
    });
    const computedHash = createHash('sha256').update(canonical).digest('hex');
    if (computedHash !== orgPolicy.sha256) {
      throw new Error(`org policy sha256 mismatch`);
    }

    // Cache it
    const cachePath = join(registryDir, `${config.registry.org}.json`);
    writeFileSync(cachePath, JSON.stringify(orgPolicy, null, 2), { mode: 0o600 });

    result.org = {
      version: orgPolicy.version,
      sha256: orgPolicy.sha256,
      layer: orgPolicy.layer
    };
  } catch (err) {
    // Try cache
    const cachePath = join(registryDir, `${config.registry.org}.json`);
    if (existsSync(cachePath)) {
      const cached = JSON.parse(readFileSync(cachePath, 'utf-8')) as PolicyVersion;
      result.org = {
        version: cached.version,
        sha256: cached.sha256,
        layer: cached.layer
      };
      result.fromCache = true;
    } else {
      throw new Error(`Failed to fetch org policy and no cache available: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // Try to fetch team policy if configured
  if (config.registry.team) {
    const teamUrl = `${config.registry.url}/api/registry/${config.registry.org}/${config.registry.team}/latest`;
    try {
      const teamResponse = await fetchImpl(teamUrl, init);
      if (!teamResponse.ok) {
        throw new Error(`HTTP ${teamResponse.status}`);
      }

      const teamPolicy = (await teamResponse.json()) as PolicyVersion;

      // Verify signature
      if (!PolicyStore.verify(teamPolicy, config.registry.public_key)) {
        throw new Error(`team policy signature verification failed`);
      }

      // Verify sha256
      const canonical = JSON.stringify({
        org: teamPolicy.org,
        team: teamPolicy.team,
        version: teamPolicy.version,
        layer: teamPolicy.layer
      });
      const computedHash = createHash('sha256').update(canonical).digest('hex');
      if (computedHash !== teamPolicy.sha256) {
        throw new Error(`team policy sha256 mismatch`);
      }

      // Cache it
      const cachePath = join(registryDir, `${config.registry.org}-${config.registry.team}.json`);
      writeFileSync(cachePath, JSON.stringify(teamPolicy, null, 2), { mode: 0o600 });

      result.team = {
        version: teamPolicy.version,
        sha256: teamPolicy.sha256,
        layer: teamPolicy.layer
      };
    } catch (err) {
      // Try cache
      const cachePath = join(registryDir, `${config.registry.org}-${config.registry.team}.json`);
      if (existsSync(cachePath)) {
        const cached = JSON.parse(readFileSync(cachePath, 'utf-8')) as PolicyVersion;
        result.team = {
          version: cached.version,
          sha256: cached.sha256,
          layer: cached.layer
        };
        result.fromCache = true;
      }
      // Team is optional, so no error if not available
    }
  }

  return result;
}

/** Load policies from cache (synchronous, for use in loadConfig). */
export function loadCachedPolicies(config: ArchRigConfig, root: string): PulledPolicies | null {
  if (!config.registry?.url || !config.registry.org) {
    return null;
  }

  if (!config.registry.public_key) {
    return null;
  }

  const registryDir = join(stateDir(root), 'registry');
  const result: PulledPolicies = { fromCache: true };

  // Load org cache
  const orgCachePath = join(registryDir, `${config.registry.org}.json`);
  if (!existsSync(orgCachePath)) {
    return null;
  }

  try {
    const orgPolicy = JSON.parse(readFileSync(orgCachePath, 'utf-8')) as PolicyVersion;

    // Verify signature
    if (!PolicyStore.verify(orgPolicy, config.registry.public_key)) {
      return null;
    }

    result.org = {
      version: orgPolicy.version,
      sha256: orgPolicy.sha256,
      layer: orgPolicy.layer
    };
  } catch {
    return null;
  }

  // Load team cache if configured
  if (config.registry.team) {
    const teamCachePath = join(registryDir, `${config.registry.org}-${config.registry.team}.json`);
    if (existsSync(teamCachePath)) {
      try {
        const teamPolicy = JSON.parse(readFileSync(teamCachePath, 'utf-8')) as PolicyVersion;

        // Verify signature
        if (!PolicyStore.verify(teamPolicy, config.registry.public_key)) {
          return null;
        }

        result.team = {
          version: teamPolicy.version,
          sha256: teamPolicy.sha256,
          layer: teamPolicy.layer
        };
      } catch {
        // Team cache invalid, but org is ok
      }
    }
  }

  return result;
}
