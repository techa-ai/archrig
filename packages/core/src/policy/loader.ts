import { loadBlocklist } from '../watch/blocklist.js';
import { resolve as resolvePath } from 'path';
import { existsSync, statSync } from 'fs';
import { readFileSync } from 'fs';
import * as yaml from 'js-yaml';
import Ajv from 'ajv';
import { ArchRigConfig, MergedConfig } from '../types.js';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { loadCachedPolicies } from '../registry/client.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

/** Load and validate archrig.yaml. configPath may be the file or the folder that holds it. */
export function loadConfig(configPath: string, root?: string): MergedConfig {
  if (statSync(configPath).isDirectory()) {
    const dir = configPath;
    const name = ['archrig.yaml', 'archrig.yml', '.archrig.yaml'].find((n) => existsSync(join(dir, n)));
    if (!name) throw new Error(`No archrig.yaml found in ${dir}`);
    root = root ?? dir;
    configPath = join(dir, name);
  }
  const content = readFileSync(configPath, 'utf-8');
  const config = yaml.load(content) as ArchRigConfig;

  validateConfig(config);

  const merged: MergedConfig = { ...config };

  // Load registry policies from cache if configured
  // Default the repo root to the config file's folder, so no caller can skip the registry by omitting it.
  const repoRoot = root ?? dirname(resolvePath(configPath));
  if (config.registry?.url && config.registry.org) {
    const cached = loadCachedPolicies(config, repoRoot);
    if (!cached) {
      const cacheFile = join(repoRoot, '.archrig', 'registry', `${config.registry.org}.json`);
      const reason = existsSync(cacheFile)
        ? 'registry policy cache failed its signature or hash check; run archrig registry pull'
        : 'registry policy not pulled; run archrig registry pull';
      merged._mergeErrors = [...(merged._mergeErrors || []), reason];
    } else {
      // Inject registry layers into config
      merged.layers = merged.layers || {};
      if (cached.org) {
        merged.layers.org = cached.org.layer;
        (merged as any)._registry = {
          ...(merged as any)._registry,
          org: { version: cached.org.version, sha256: cached.org.sha256 }
        };
      }
      if (cached.team) {
        merged.layers.department = cached.team.layer;
        (merged as any)._registry = {
          ...(merged as any)._registry,
          team: { version: cached.team.version, sha256: cached.team.sha256 }
        };
      }
    }
  }

  // Packages Watch has learned are malware: only ever adds blocks.
  const watchBl = loadBlocklist(repoRoot);
  if (watchBl) merged._watchBlocklist = watchBl;

  return merged;
}

export function validateConfig(config: ArchRigConfig): void {
  const schemaPath = join(__dirname, '../../schema/archrig.schema.json');
  const schema = JSON.parse(readFileSync(schemaPath, 'utf-8'));

  const ajv = new Ajv();
  const validate = ajv.compile(schema);
  const valid = validate(config);

  if (!valid) {
    const errors = validate.errors?.map(err => `${err.instancePath} ${err.message}`).join(', ');
    throw new Error(`Invalid ArchRig configuration: ${errors}`);
  }
}
