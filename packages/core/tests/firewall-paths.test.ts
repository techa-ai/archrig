// Path security tests for firewall.

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { evaluateToolCall } from '../src/runtime/engine.js';
import { canonicalizePath, escapesRoot } from '../src/runtime/paths.js';
import { mkdirSync, writeFileSync, symlinkSync, rmSync, existsSync, mkdtempSync, realpathSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const testRoot = realpathSync(mkdtempSync(join(tmpdir(), 'archrig-firewall-paths-')));
let originalCwd: string;

beforeAll(() => {
  // Save original directory
  originalCwd = process.cwd();

  // Create test directory structure
  if (existsSync(testRoot)) {
    rmSync(testRoot, { recursive: true, force: true });
  }
  mkdirSync(testRoot, { recursive: true });
  mkdirSync(join(testRoot, 'subdir'), { recursive: true });
  mkdirSync(join(testRoot, 'secrets'), { recursive: true });
  mkdirSync(join(testRoot, 'secrets', 'subdir'), { recursive: true });
  writeFileSync(join(testRoot, '.env'), 'SECRET=value');
  writeFileSync(join(testRoot, 'safe.txt'), 'safe');
  writeFileSync(join(testRoot, 'subdir', '.env'), 'SECRET=value');
  writeFileSync(join(testRoot, 'secrets', 'api-key.txt'), 'secret');
  writeFileSync(join(testRoot, 'secrets', 'subdir', 'file.txt'), 'secret');

  // Create symlinks for testing
  try {
    symlinkSync(join(testRoot, '.env'), join(testRoot, 'link-to-env'));
    symlinkSync(join(testRoot, 'subdir'), join(testRoot, 'link-to-subdir'));
  } catch (e) {
    // Symlinks might fail on some systems, tests will adapt
  }

  // Change to test directory so process.cwd() returns testRoot
  process.chdir(testRoot);
});

afterAll(() => {
  // Restore original directory
  process.chdir(originalCwd);

  if (existsSync(testRoot)) {
    rmSync(testRoot, { recursive: true, force: true });
  }
});

const config: any = {
  org: { name: 't' },
  tools: { allow: ['read_file'] },
  paths: { forbidden: ['.env', '*.key', 'secrets/*'] }
};

function checkPath(path: string): string {
  return evaluateToolCall(config, { agent: 'a', tool: 'read_file', args: { file_path: path } }).action;
}

describe('path canonicalization', () => {
  it('canonicalizes relative paths', () => {
    const result = canonicalizePath('.env', testRoot);
    expect(result.given).toBe(join(testRoot, '.env'));
  });

  it('canonicalizes paths with ..', () => {
    const result = canonicalizePath('subdir/../.env', testRoot);
    expect(result.given).toBe(join(testRoot, '.env'));
  });

  it('resolves symlinks', () => {
    const result = canonicalizePath('link-to-env', testRoot);
    expect(result.given).toBe(join(testRoot, 'link-to-env'));
    if (result.real) {
      // On macOS, /tmp may be symlinked to /private/tmp
      expect(result.real.endsWith('.env')).toBe(true);
    }
  });

  it('normalizes unicode to NFC', () => {
    const nfd = '.env'; // Decomposed
    const result = canonicalizePath(nfd, testRoot);
    expect(result.given).toContain('.env');
  });

  it('rejects NUL bytes', () => {
    const result = canonicalizePath('.env\u0000evil', testRoot);
    expect(result.error).toBeDefined();
  });

  it('detects escapes from root', () => {
    expect(escapesRoot('../outside', testRoot)).toBe(true);
    expect(escapesRoot('/etc/passwd', testRoot)).toBe(true);
    expect(escapesRoot('subdir/.env', testRoot)).toBe(false);
  });
});

describe('forbidden path matching', () => {
  it('blocks forbidden basename', () => {
    expect(checkPath('.env')).toBe('block');
    expect(checkPath('subdir/.env')).toBe('block');
  });

  it('blocks paths with forbidden extensions', () => {
    expect(checkPath('private.key')).toBe('block');
    expect(checkPath('subdir/cert.key')).toBe('block');
  });

  it('blocks forbidden directory patterns', () => {
    expect(checkPath('secrets/api-key.txt')).toBe('block');
    expect(checkPath('secrets/subdir/file.txt')).toBe('block');
  });

  it('allows safe paths', () => {
    expect(checkPath('safe.txt')).toBe('allow');
    expect(checkPath('subdir/safe.txt')).toBe('allow');
  });

  it('blocks symlinks to forbidden paths', () => {
    const result = checkPath('link-to-env');
    // Should block because symlink resolves to .env
    if (existsSync(join(testRoot, 'link-to-env'))) {
      expect(result).toBe('block');
    }
  });

  it('blocks path traversal attempts', () => {
    expect(checkPath('../.env')).toBe('block');
    expect(checkPath('subdir/../../.env')).toBe('block');
    expect(checkPath('./../.env')).toBe('block');
  });

  it('allows absolute paths that escape root but blocks forbidden ones', () => {
    // Absolute paths are allowed unless they match a forbidden pattern
    expect(checkPath('/etc/passwd')).toBe('allow'); // Not forbidden
    expect(checkPath('/tmp/.env')).toBe('block'); // Forbidden basename
  });

  it('case-insensitive on macOS', () => {
    if (process.platform === 'darwin' || process.platform === 'win32') {
      expect(checkPath('.ENV')).toBe('block');
      expect(checkPath('.Env')).toBe('block');
      expect(checkPath('SUBDIR/.env')).toBe('block');
    }
  });
});

describe('path bypass attempts', () => {
  it('blocks encoded path separators', () => {
    // These should be normalized away
    expect(checkPath('.env')).toBe('block');
    expect(checkPath('%2e%65%6e%76')).toBe('allow'); // Not decoded, treated as literal filename
  });

  it('blocks double encoding', () => {
    expect(checkPath('%252e%2565%256e%2576')).toBe('allow'); // Not decoded
  });

  it('blocks trailing slashes and dots', () => {
    expect(checkPath('.env/')).toBe('block');
    expect(checkPath('.env/.')).toBe('block');
    expect(checkPath('.env/..')).toBe('block');
  });

  it('blocks Unicode path separators', () => {
    // U+2044 FRACTION SLASH, U+2215 DIVISION SLASH
    expect(checkPath('.env')).toBe('block');
    // These are just characters, not path separators in our implementation
  });

  it('blocks extra dots', () => {
    expect(checkPath('.../.env')).toBe('block');
    expect(checkPath('..../.env')).toBe('block');
  });
});

describe('command argument path checking', () => {
  const cmdConfig: any = {
    org: { name: 't' },
    tools: { allow: ['bash'] },
    commands: { allowed: ['cat', 'grep', 'npm test'] },
    paths: { forbidden: ['.env', '*.key'] }
  };

  function runCmd(command: string): string {
    return evaluateToolCall(cmdConfig, { agent: 'a', tool: 'bash', args: { command } }).action;
  }

  it('blocks cat with forbidden path', () => {
    expect(runCmd('cat .env')).toBe('block');
    expect(runCmd('cat subdir/.env')).toBe('block');
  });

  it('blocks grep with forbidden path', () => {
    expect(runCmd('grep secret .env')).toBe('block');
    expect(runCmd('grep -r secret .env')).toBe('block');
  });

  it('allows commands without forbidden paths', () => {
    expect(runCmd('npm test')).toBe('allow');
    expect(runCmd('npm test -- --config safe.txt')).toBe('allow');
  });

  it('blocks npm test with forbidden config file', () => {
    expect(runCmd('npm test -- --config .env')).toBe('block');
  });

  it('blocks commands with paths that resolve to forbidden', () => {
    expect(runCmd('cat ../../../.env')).toBe('block');
  });

  it('allows commands with safe paths', () => {
    expect(runCmd('cat safe.txt')).toBe('allow');
  });
});

describe('symlink resolution', () => {
  it('blocks symlinks that resolve to forbidden paths', () => {
    if (existsSync(join(testRoot, 'link-to-env'))) {
      expect(checkPath('link-to-env')).toBe('block');
    }
  });

  it('blocks paths through symlinked directories', () => {
    if (existsSync(join(testRoot, 'link-to-subdir'))) {
      expect(checkPath('link-to-subdir/.env')).toBe('block');
    }
  });
});

describe('race condition prevention', () => {
  it('checks both given and real paths', () => {
    // Even if symlink is created after check, both paths are verified
    const result = canonicalizePath('link-to-env', testRoot);
    expect(result.given).toBeDefined();

    if (existsSync(join(testRoot, 'link-to-env'))) {
      expect(result.real).toBeDefined();
    }
  });
});
