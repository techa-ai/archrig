import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync, readFileSync, existsSync, mkdirSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { compileConfig } from '../src/compiler/index.js';

const config: any = { org: { name: 'T' }, tools: { allow: ['read_file'] }, paths: { forbidden: ['.env'] } };

describe('archrig build keeps the user files it does not own', () => {
  it('keeps an existing CLAUDE.md and adds one ArchRig block, replaced on rebuild', () => {
    const d = mkdtempSync(join(tmpdir(), 'ar-build-'));
    writeFileSync(join(d, 'CLAUDE.md'), '# My project\nUse pnpm.\n');
    compileConfig(config, d);
    compileConfig(config, d);
    const md = readFileSync(join(d, 'CLAUDE.md'), 'utf-8');
    expect(md.startsWith('# My project\nUse pnpm.')).toBe(true);
    expect(md.split('<!-- archrig:begin').length - 1).toBe(1);
    expect(md).toContain('.env');
    rmSync(d, { recursive: true, force: true });
  });

  it('does not create .git outside a git repository', () => {
    const d = mkdtempSync(join(tmpdir(), 'ar-build-'));
    compileConfig(config, d);
    expect(existsSync(join(d, '.git'))).toBe(false);
    rmSync(d, { recursive: true, force: true });
  });

  it('never replaces a git hook the user already has', () => {
    const d = mkdtempSync(join(tmpdir(), 'ar-build-'));
    mkdirSync(join(d, '.git', 'hooks'), { recursive: true });
    writeFileSync(join(d, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(join(d, '.git', 'hooks', 'pre-commit'), '#!/bin/sh\nnpx lint-staged\n');
    compileConfig(config, d);
    expect(readFileSync(join(d, '.git', 'hooks', 'pre-commit'), 'utf-8')).toContain('lint-staged');
    expect(readFileSync(join(d, '.git', 'hooks', 'pre-push'), 'utf-8')).toContain('archrig check --stage=pre-push');
    rmSync(d, { recursive: true, force: true });
  });
});
