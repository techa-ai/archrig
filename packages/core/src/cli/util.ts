// OWNER: lead. Shared CLI helpers.
import { existsSync } from 'fs';
import { dirname, join } from 'path';

/** Config file name in dir (default the current directory). */
export function findConfig(dir = '.'): string {
  const candidates = ['archrig.yaml', 'archrig.yml', '.archrig.yaml'];
  for (const candidate of candidates) {
    if (existsSync(join(dir, candidate))) return candidate;
  }
  throw new Error('No archrig.yaml found in current directory');
}

/** Find repo root from any path (walks up looking for .git or archrig.yaml). */
export function findRepoRoot(start: string): string {
  let current = start;
  while (current !== '/') {
    if (existsSync(join(current, '.git')) || existsSync(join(current, 'archrig.yaml'))) {
      return current;
    }
    current = dirname(current);
  }
  throw new Error('Not in an ArchRig repository');
}

/** Read --name=value or --name value from args. */
export function flag(args: string[], name: string): string | undefined {
  const eq = args.find((a) => a.startsWith(`--${name}=`));
  if (eq) return eq.slice(name.length + 3);
  const i = args.indexOf(`--${name}`);
  if (i >= 0 && i + 1 < args.length && !args[i + 1].startsWith('--')) return args[i + 1];
  return undefined;
}
