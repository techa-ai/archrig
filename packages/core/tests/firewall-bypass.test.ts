// Bypass tests for firewall command checking.

import { describe, it, expect } from 'vitest';
import { evaluateToolCall } from '../src/runtime/engine.js';
import { parseShell, matchCommandPrefix } from '../src/runtime/shell.js';

const config: any = {
  org: { name: 't' },
  tools: { allow: ['bash'] },
  commands: { allowed: ['npm test', 'git status'] }
};

function run(command: string): string {
  return evaluateToolCall(config, { agent: 'a', tool: 'bash', args: { command } }).action;
}

describe('firewall bypass protection', () => {
  describe('quote normalization bypasses', () => {
    it('blocks npm testx when only npm test allowed', () => {
      expect(run('npm testx')).toBe('block');
      expect(run('npm test-extra')).toBe('block');
      expect(run('npm testing')).toBe('block');
    });

    it('allows quoted command equivalents', () => {
      expect(run('"npm" test')).toBe('allow');
      expect(run("'npm' test")).toBe('allow');
      expect(run('npm "test"')).toBe('allow');
    });

    it('handles split quotes correctly', () => {
      // "n""pm" test is valid shell and results in npm
      expect(run('"n""pm" test')).toBe('allow');
      expect(run("'n''pm' test")).toBe('allow');
    });

    it('blocks whitespace variants', () => {
      expect(run('npm\ttest')).toBe('allow'); // Tab is valid whitespace
      expect(run('npm  test')).toBe('allow'); // Multiple spaces OK
      expect(run('npm\ntest')).toBe('block'); // Newline is a separator
    });
  });

  describe('environment variable bypasses', () => {
    it('blocks commands with env var assignments', () => {
      expect(run('FOO=bar npm test')).toBe('block');
      expect(run('PATH=/evil npm test')).toBe('block');
      expect(run('NODE_OPTIONS=--inspect npm test')).toBe('block');
    });
  });

  describe('unicode and encoding bypasses', () => {
    it('blocks unicode lookalikes', () => {
      // These look like npm but are different Unicode characters
      expect(run('npm test')).toBe('allow'); // normal
      expect(run('ｎpm test')).toBe('block'); // fullwidth n
      expect(run('npm tеst')).toBe('block'); // cyrillic e
    });

    it('handles unicode normalization', () => {
      // Test NFC normalization
      const nfc = 'npm test';
      const nfd = 'npm test'; // Decomposed form (visually same)
      expect(run(nfc)).toBe('allow');
      expect(run(nfd)).toBe('allow');
    });
  });

  describe('shell expansion bypasses', () => {
    it('blocks command substitution variants', () => {
      expect(run('npm test $(whoami)')).toBe('block');
      expect(run('npm test `whoami`')).toBe('block');
      expect(run('npm test $((1+1))')).toBe('block');
    });

    it('blocks variable expansion', () => {
      expect(run('npm test ${PATH}')).toBe('block');
      expect(run('npm test $HOME')).toBe('block');
    });

    it('blocks process substitution', () => {
      expect(run('npm test <(echo foo)')).toBe('block');
      expect(run('npm test >(cat)')).toBe('block');
    });
  });

  describe('redirect bypasses', () => {
    it('allows safe redirects', () => {
      expect(run('npm test > /dev/null')).toBe('allow');
      expect(run('npm test 2>&1')).toBe('allow');
      expect(run('npm test 2> /dev/null')).toBe('allow');
    });

    it('blocks redirects to other paths', () => {
      expect(run('npm test > output.txt')).toBe('block');
      expect(run('npm test >> log.txt')).toBe('block');
      expect(run('npm test < input.txt')).toBe('block');
    });
  });

  describe('control character bypasses', () => {
    it('blocks all control characters', () => {
      expect(run('npm test\u0000rm')).toBe('block'); // NUL
      expect(run('npm test\u0001rm')).toBe('block'); // SOH
      expect(run('npm test\u001brm')).toBe('block'); // ESC
    });

    it('blocks CRLF variants', () => {
      expect(run('npm test\r\nrm -rf /')).toBe('block');
      expect(run('npm test\rrm -rf /')).toBe('block');
      expect(run('npm test\nrm -rf /')).toBe('block');
    });
  });

  describe('builtin bypasses', () => {
    it('blocks eval and exec', () => {
      expect(run('eval "rm -rf /"')).toBe('block');
      expect(run('exec rm -rf /')).toBe('block');
    });
  });

  describe('chaining bypasses', () => {
    it('blocks all chaining operators', () => {
      expect(run('npm test; rm')).toBe('block');
      expect(run('npm test & rm')).toBe('block');
      expect(run('npm test && rm')).toBe('block');
      expect(run('npm test | rm')).toBe('block');
      expect(run('npm test || rm')).toBe('block');
    });

    it('blocks chaining in quotes (double quotes)', () => {
      // Backticks and $( work inside double quotes
      expect(run('npm test "`rm`"')).toBe('block');
      expect(run('npm test "$(rm)"')).toBe('block');
    });
  });

  describe('edge cases', () => {
    it('blocks unbalanced quotes', () => {
      expect(run('npm test "unfinished')).toBe('block');
      expect(run("npm test 'unfinished")).toBe('block');
    });

    it('blocks empty command', () => {
      // Empty command has no argv, so matchCommandPrefix returns false
      expect(run('')).toBe('block');
    });

    it('handles escapes correctly', () => {
      // Escaped dollar in quotes is safe
      expect(run('npm test "\\$"')).toBe('allow');
      // Backslash escape turns semicolon into argument, but legacy check sees semicolon char
      // Defense in depth: shellControl blocks any semicolon, even escaped (conservative)
      expect(run('npm test foo\\;bar')).toBe('block');
    });
  });
});

describe('shell parser', () => {
  it('parses simple command', () => {
    const result = parseShell('npm test');
    expect(result.argv).toEqual(['npm', 'test']);
    expect(result.constructs).toEqual([]);
  });

  it('detects command substitution', () => {
    const result = parseShell('echo $(whoami)');
    expect(result.constructs).toContain('$(');
  });

  it('detects backticks', () => {
    const result = parseShell('echo `whoami`');
    expect(result.constructs).toContain('backtick');
  });

  it('detects env assignments', () => {
    const result = parseShell('FOO=bar cmd');
    expect(result.constructs).toContain('env_assignment');
  });

  it('handles quotes correctly', () => {
    const result = parseShell('"npm" "test"');
    expect(result.argv).toEqual(['npm', 'test']);
    expect(result.constructs).toEqual([]);
  });

  it('detects unbalanced quotes', () => {
    const result = parseShell('npm "test');
    expect(result.constructs).toContain('parse_error');
  });

  it('normalizes quoted commands', () => {
    expect(matchCommandPrefix('npm test', 'npm test')).toBe(true);
    expect(matchCommandPrefix('npm test', '"npm" test')).toBe(true);
    expect(matchCommandPrefix('npm test', 'npm "test"')).toBe(true);
    expect(matchCommandPrefix('npm test', 'npm test extra')).toBe(true);
    expect(matchCommandPrefix('npm test', 'npm testx')).toBe(false);
    expect(matchCommandPrefix('npm test', 'npm')).toBe(false);
  });
});
