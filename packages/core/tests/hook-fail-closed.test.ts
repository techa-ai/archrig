import { describe, it, expect } from 'vitest';
import { spawnSync } from 'child_process';
import { existsSync } from 'fs';
import { join } from 'path';

// Runs the built CLI, so it needs npm run build first; skipped when dist is missing.
const cli = join(__dirname, '..', 'dist', 'cli', 'index.js');

describe.skipIf(!existsSync(cli))('archrig hook claude fails closed', () => {
  it('exits 2 (block) when the hook input is broken', () => {
    const r = spawnSync(process.execPath, [cli, 'hook', 'claude'], { input: 'not json', encoding: 'utf-8' });
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('ArchRig blocked this action');
  });

  it('--help prints usage and does not run the command', () => {
    const r = spawnSync(process.execPath, [cli, 'bench', '--help'], { encoding: 'utf-8', timeout: 5000 });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Usage: archrig bench');
  });
});
