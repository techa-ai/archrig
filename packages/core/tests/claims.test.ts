import { describe, it, expect, beforeAll } from 'vitest';
import { mkdtempSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { verifyClaim } from '../src/verify/claims';
import type { ArchRigConfig } from '../src/types';

let root = '';
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'archrig-claims-'));
  execFileSync('git', ['init', '-q'], { cwd: root });
  writeFileSync(join(root, 'a.ts'), 'export function realThing() {}\n');
  mkdirSync(join(root, 'docs'));
  writeFileSync(join(root, 'docs/api.md'), 'This is the official API documentation for the project.\n');
});

describe('verifyClaim', () => {
  const log = new Map([['test:unit', { passed: true, timestamp: 'x' }], ['test:lint', { passed: false, timestamp: 'x' }]]);
  it('file_exists true and false', () => {
    expect(verifyClaim({ kind: 'file_exists', value: 'a.ts' }, log, root).verified).toBe(true);
    expect(verifyClaim({ kind: 'file_exists', value: 'b.ts' }, log, root).verified).toBe(false);
  });
  it('refuses paths outside the repo', () => {
    expect(verifyClaim({ kind: 'file_exists', value: '../../etc/passwd' }, log, root).verified).toBe(false);
    expect(verifyClaim({ kind: 'file_exists', value: '/etc/passwd' }, log, root).verified).toBe(false);
  });
  it('command_passed needs that exact check, run by archrig, passing', () => {
    expect(verifyClaim({ kind: 'command_passed', value: 'test:unit' }, log, root).verified).toBe(true);
    expect(verifyClaim({ kind: 'command_passed', value: 'test:lint' }, log, root).verified).toBe(false);
    expect(verifyClaim({ kind: 'command_passed', value: 'test:e2e' }, log, root).verified).toBe(false);
  });
  it('file_changed is not open to shell injection', () => {
    const marker = join(root, 'pwned');
    verifyClaim({ kind: 'file_changed', value: `a.ts"; touch ${marker}; echo "` }, log, root);
    expect(existsSync(marker)).toBe(false);
    expect(verifyClaim({ kind: 'file_changed', value: 'a.ts' }, log, root).verified).toBe(true);
  });
  it('symbol_exists finds real definitions only', () => {
    expect(verifyClaim({ kind: 'symbol_exists', value: 'realThing' }, log, root).verified).toBe(true);
    expect(verifyClaim({ kind: 'symbol_exists', value: 'madeUpThing' }, log, root).verified).toBe(false);
  });
});

describe('verifyClaim source_quote', () => {
  const log = new Map();
  const config: ArchRigConfig = {
    org: { name: 'test' },
    sources: {
      approved: ['docs/*.md', 'src/**/*.ts']
    }
  };

  it('verifies quotes in approved sources', () => {
    const result = verifyClaim(
      { kind: 'source_quote', source: 'docs/api.md', quote: 'official API documentation' },
      log,
      root,
      config
    );
    expect(result.verified).toBe(true);
  });

  it('blocks quotes under 12 characters', () => {
    const result = verifyClaim(
      { kind: 'source_quote', source: 'docs/api.md', quote: 'short' },
      log,
      root,
      config
    );
    expect(result.verified).toBe(false);
    expect(result.control).toBe('AR-GND-02');
  });

  it('blocks unapproved sources', () => {
    const result = verifyClaim(
      { kind: 'source_quote', source: 'private/secret.md', quote: 'long enough quote here' },
      log,
      root,
      config
    );
    expect(result.verified).toBe(false);
    expect(result.control).toBe('AR-GND-04');
  });

  it('blocks missing files', () => {
    const result = verifyClaim(
      { kind: 'source_quote', source: 'docs/missing.md', quote: 'long enough quote here' },
      log,
      root,
      config
    );
    expect(result.verified).toBe(false);
    expect(result.control).toBe('AR-GND-04');
  });

  it('blocks quotes not found in file', () => {
    const result = verifyClaim(
      { kind: 'source_quote', source: 'docs/api.md', quote: 'this text does not appear anywhere' },
      log,
      root,
      config
    );
    expect(result.verified).toBe(false);
    expect(result.control).toBe('AR-GND-02');
  });

  it('requires both source and quote', () => {
    const r1 = verifyClaim({ kind: 'source_quote', source: 'docs/api.md' }, log, root, config);
    expect(r1.verified).toBe(false);
    expect(r1.control).toBe('AR-GND-02');

    const r2 = verifyClaim({ kind: 'source_quote', quote: 'some quote' }, log, root, config);
    expect(r2.verified).toBe(false);
    expect(r2.control).toBe('AR-GND-02');
  });

  it('normalizes whitespace', () => {
    const result = verifyClaim(
      { kind: 'source_quote', source: 'docs/api.md', quote: 'official   API   documentation' },
      log,
      root,
      config
    );
    expect(result.verified).toBe(true);
  });

  it('refuses paths outside repo', () => {
    const result = verifyClaim(
      { kind: 'source_quote', source: '../../../etc/passwd', quote: 'long enough quote here' },
      log,
      root,
      config
    );
    expect(result.verified).toBe(false);
  });
});
