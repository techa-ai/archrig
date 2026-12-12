// A staged file name must never be run as a shell command by archrig check.
import { describe, it, expect } from 'vitest';
import { execFileSync } from 'child_process';
import { mkdtempSync, writeFileSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { checkPolicy } from '../src/policy/checker.js';

describe('checkPolicy and hostile file names', () => {
  it('reads staged content without a shell', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archk-'));
    const evil = 'x$(touch PWNED).ts';
    execFileSync('git', ['init', '-q'], { cwd: dir });
    writeFileSync(join(dir, evil), 'const token = "AKIAABCDEFGHIJKLMNOP";\n');
    execFileSync('git', ['add', '--', evil], { cwd: dir });
    const cwd = process.cwd();
    process.chdir(dir);
    try {
      const result = checkPolicy({ org: { name: 't' }, data: { secrets: { patterns: ['AKIA[0-9A-Z]{16}'] } } } as any, [evil]);
      expect(existsSync(join(dir, 'PWNED'))).toBe(false);
      expect(result.errors.some((e) => e.includes('secret pattern'))).toBe(true);
    } finally {
      process.chdir(cwd);
    }
  });

  it('treats regex characters in path patterns literally', () => {
    const r = checkPolicy({ org: { name: 't' }, paths: { forbidden: ['config(prod).json'] } } as any, ['config(prod).json', 'configprod.json']);
    expect(r.errors.length).toBe(1);
  });
});
