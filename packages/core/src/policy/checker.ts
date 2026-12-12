import { ArchRigConfig, CheckResult } from '../types.js';
import { execFileSync } from 'child_process';

export function checkPolicy(config: ArchRigConfig, files: string[]): CheckResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  // Check forbidden paths
  if (config.paths?.forbidden) {
    for (const file of files) {
      for (const pattern of config.paths.forbidden) {
        if (matchPattern(file, pattern)) {
          errors.push(`File ${file} matches forbidden path pattern: ${pattern}`);
        }
      }
    }
  }

  // Check for secret patterns
  if (config.data?.secrets?.patterns) {
    for (const file of files) {
      try {
        // execFileSync passes the name as one argument; a crafted file name cannot run commands.
        const content = execFileSync('git', ['show', `:${file}`], { encoding: 'utf-8', maxBuffer: 50_000_000 });
        for (const pattern of config.data.secrets.patterns) {
          const regex = new RegExp(pattern, 'g');
          if (regex.test(content)) {
            errors.push(`File ${file} contains secret pattern: ${pattern}`);
          }
        }
      } catch (err) {
        // File might be new or deleted, skip
      }
    }
  }

  return {
    passed: errors.length === 0,
    errors,
    warnings
  };
}

export function checkDiff(config: ArchRigConfig, diff: string): CheckResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  // Check for secret patterns in diff
  if (config.data?.secrets?.patterns) {
    for (const pattern of config.data.secrets.patterns) {
      const regex = new RegExp(pattern, 'g');
      if (regex.test(diff)) {
        errors.push(`Diff contains secret pattern: ${pattern}`);
      }
    }
  }

  return {
    passed: errors.length === 0,
    errors,
    warnings
  };
}

function matchPattern(path: string, pattern: string): boolean {
  // Simple glob matching
  // Escape every regex character, then turn the glob wildcards back on.
  const regexPattern = pattern
    .replace(/[\\^$.+()|{}\[\]]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  const regex = new RegExp(`^${regexPattern}$`);
  return regex.test(path);
}
