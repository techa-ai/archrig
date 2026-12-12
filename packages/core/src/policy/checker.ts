import { ArchRigConfig, CheckResult } from '../types.js';
import { execSync } from 'child_process';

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
        const content = execSync(`git show :${file}`, { encoding: 'utf-8' });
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
  const regexPattern = pattern
    .replace(/\./g, '\\.')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  const regex = new RegExp(`^${regexPattern}$`);
  return regex.test(path);
}
