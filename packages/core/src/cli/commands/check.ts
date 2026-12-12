import { loadConfig } from '../../policy/loader.js';
import { mergeLayers } from '../../policy/merger.js';
import { checkPolicy } from '../../policy/checker.js';
import { execFileSync } from 'child_process';
import { findConfig, flag } from '../util.js';

export async function run(args: string[]): Promise<void> {
  const configPath = findConfig();
  const config = loadConfig(configPath);
  const merged = mergeLayers(config);

  // Get files to check: staged by default, or changed from base if --diff given
  const diffBase = flag(args, 'diff');
  let filesToCheck: string[];

  if (diffBase) {
    // Compare to base ref (AR-GAT-05: server side duplicate)
    try {
      const output = execFileSync('git', ['diff', '--name-only', diffBase, 'HEAD'], { encoding: 'utf-8' });
      filesToCheck = output.split('\n').filter(f => f.trim());
      console.log(`Checking ${filesToCheck.length} files changed from ${diffBase}...`);
    } catch (err) {
      console.error(`Failed to get diff from ${diffBase}: ${(err as Error).message}`);
      process.exit(1);
    }
  } else {
    // Default: staged files
    let output = '';
    try {
      output = execFileSync('git', ['diff', '--cached', '--name-only'], { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch {
      console.error('archrig check reads the files staged in git, and this folder is not a git repository.\nRun git init (or work inside your repo), stage your changes with git add, then run archrig check again.');
      process.exit(1);
    }
    filesToCheck = output.split('\n').filter(f => f.trim());
    console.log(`Checking ${filesToCheck.length} staged files...`);
  }

  const result = checkPolicy(merged, filesToCheck);

  if (!result.passed) {
    console.error('Policy check failed:');
    result.errors.forEach(err => console.error(`  ${err}`));
    process.exit(1);
  }

  // Run gate checks if stage specified
  const stageArg = args.find(a => a.startsWith('--stage='));
  if (stageArg) {
    const stage = stageArg.split('=')[1];
    const gate = merged.gates?.[stage as keyof typeof merged.gates];

    if (gate?.checks) {
      console.log(`Running ${stage} gate checks...`);
      let failed = false;

      for (const check of gate.checks) {
        try {
          console.log(`  ${check.name}: ${check.command}`);
          execFileSync('sh', ['-c', check.command], { stdio: 'inherit' });
          console.log(`  ${check.name}: passed`);
        } catch (err) {
          console.error(`  ${check.name}: failed`);
          if (check.required !== false) {
            failed = true;
          }
        }
      }

      if (failed) {
        console.error('Required gate checks failed');
        process.exit(1);
      }
    }
  }

  console.log('All checks passed.');

}
