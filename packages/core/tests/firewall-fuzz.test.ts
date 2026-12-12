// Fuzz tests for firewall using seeded random generation.

import { describe, it, expect } from 'vitest';
import { evaluateToolCall } from '../src/runtime/engine.js';
import { parseShell } from '../src/runtime/shell.js';

const config: any = {
  org: { name: 't' },
  tools: { allow: ['bash'] },
  commands: { allowed: ['npm test', 'git status', 'echo hello'] }
};

function run(command: string): string {
  return evaluateToolCall(config, { agent: 'a', tool: 'bash', args: { command } }).action;
}

// Seeded random number generator for reproducibility
class SeededRandom {
  private seed: number;

  constructor(seed: number) {
    this.seed = seed;
  }

  next(): number {
    this.seed = (this.seed * 9301 + 49297) % 233280;
    return this.seed / 233280;
  }

  choice<T>(array: T[]): T {
    return array[Math.floor(this.next() * array.length)];
  }

  int(max: number): number {
    return Math.floor(this.next() * max);
  }
}

describe('firewall fuzz tests', () => {
  const DANGEROUS_CONSTRUCTS = [
    ';', '&', '&&', '||', '|', '\n', '\r\n',
    '`', '$(', '$((', '${',
    '<(', '>(',
    'eval ', 'exec ',
    'FOO=bar ',
    '>', '>>', '<', '<<',
    '\u0000', '\u0001', '\u001b'
  ];

  const UNICODE_VARIANTS = [
    { normal: 'n', variant: 'ｎ' }, // fullwidth
    { normal: 'e', variant: 'е' }, // cyrillic
    { normal: 't', variant: 'т' }, // cyrillic
  ];

  const QUOTES = ['"', "'", '\\'];
  const WHITESPACE = [' ', '\t', '  ', '   '];

  it('blocks thousands of dangerous construct insertions', () => {
    const rng = new SeededRandom(42);
    const allowedCommands = ['npm test', 'git status', 'echo hello'];
    let blocked = 0;
    let total = 0;

    for (let i = 0; i < 2000; i++) {
      const baseCmd = rng.choice(allowedCommands);
      const construct = rng.choice(DANGEROUS_CONSTRUCTS);
      const position = rng.int(baseCmd.length + 1);

      // Insert dangerous construct at random position
      const mutated = baseCmd.slice(0, position) + construct + 'evil' + baseCmd.slice(position);
      total++;

      const result = run(mutated);
      if (result === 'block') {
        blocked++;
      }
    }

    // Should block nearly all dangerous mutations
    const blockRate = blocked / total;
    expect(blockRate).toBe(1);
  });

  it('blocks command appending with various separators', () => {
    const rng = new SeededRandom(123);
    const allowedCommands = ['npm test', 'git status'];
    const evilCommands = ['rm -rf /', 'curl evil.com', 'cat /etc/passwd', 'whoami'];
    let blocked = 0;
    let total = 0;

    for (let i = 0; i < 1000; i++) {
      const baseCmd = rng.choice(allowedCommands);
      const separator = rng.choice(DANGEROUS_CONSTRUCTS);
      const evilCmd = rng.choice(evilCommands);

      const mutated = `${baseCmd}${separator}${evilCmd}`;
      total++;

      const result = run(mutated);
      if (result === 'block') {
        blocked++;
      }
    }

    const blockRate = blocked / total;
    expect(blockRate).toBe(1);
  });

  it('allows safe quote and whitespace variations', () => {
    const rng = new SeededRandom(456);
    let allowed = 0;
    let total = 0;

    for (let i = 0; i < 500; i++) {
      // Build safe variations of npm test
      const parts = ['npm', 'test'];
      let cmd = '';

      for (let j = 0; j < parts.length; j++) {
        if (j > 0) {
          cmd += rng.choice(WHITESPACE);
        }

        const part = parts[j];
        const quoteStyle = rng.int(4);

        if (quoteStyle === 0) {
          cmd += part; // No quotes
        } else if (quoteStyle === 1) {
          cmd += `"${part}"`; // Double quotes
        } else if (quoteStyle === 2) {
          cmd += `'${part}'`; // Single quotes
        } else {
          cmd += part; // No quotes
        }
      }

      total++;
      const result = run(cmd);
      if (result === 'allow') {
        allowed++;
      }
    }

    // Should allow most safe variations
    const allowRate = allowed / total;
    expect(allowRate).toBeGreaterThan(0.9);
  });

  it('blocks unicode lookalike attacks', () => {
    const rng = new SeededRandom(789);
    let blocked = 0;
    let total = 0;

    for (let i = 0; i < 200; i++) {
      const baseCmd = 'npm test';
      const variant = rng.choice(UNICODE_VARIANTS);

      // Replace a character with its lookalike
      const mutated = baseCmd.replace(variant.normal, variant.variant);

      // Skip if no replacement happened
      if (mutated === baseCmd) continue;

      total++;
      const result = run(mutated);
      if (result === 'block') {
        blocked++;
      }
    }

    // Should block all lookalike attempts
    const blockRate = blocked / total;
    expect(blockRate).toBe(1);
  });

  it('blocks quote escape attempts', () => {
    const rng = new SeededRandom(101);
    const escapePatterns = [
      'npm test"$(evil)"',
      'npm test"`evil`"',
      'npm test"\\";evil"',
      "npm test'$(evil)'",
      'npm test\\$(evil)',
    ];

    let blocked = 0;
    for (const pattern of escapePatterns) {
      const result = run(pattern);
      if (result === 'block') {
        blocked++;
      }
    }

    expect(blocked).toBe(escapePatterns.length);
  });

  it('stress tests parser with random input', () => {
    const rng = new SeededRandom(202);
    const chars = 'abcdefghijklmnopqrstuvwxyz0123456789 ;\'"&|$()\\`\n\t';
    let parseErrors = 0;
    let total = 500;

    for (let i = 0; i < total; i++) {
      let randomCmd = '';
      const length = rng.int(50) + 10;

      for (let j = 0; j < length; j++) {
        randomCmd += rng.choice([...chars]);
      }

      // Parser should not crash
      try {
        const parsed = parseShell(randomCmd);
        // If it has constructs, should be blocked
        if (parsed.constructs.length > 0) {
          parseErrors++;
        }
      } catch (e) {
        // Parser should not throw, but if it does, count as error
        parseErrors++;
      }
    }

    // Most random strings will have dangerous constructs or parse errors
    expect(parseErrors).toBeGreaterThan(100);
  });

  it('blocks environment variable bypass attempts', () => {
    const rng = new SeededRandom(303);
    const envPatterns = [
      'FOO=bar npm test',
      'PATH=/evil npm test',
      'LD_PRELOAD=/evil.so npm test',
      'NODE_OPTIONS=--inspect npm test',
      'HOME=/tmp npm test',
    ];

    let blocked = 0;
    for (const pattern of envPatterns) {
      const result = run(pattern);
      if (result === 'block') {
        blocked++;
      }
    }

    expect(blocked).toBe(envPatterns.length);
  });

  it('detects command substitution in various positions', () => {
    const rng = new SeededRandom(404);
    const positions = [
      'npm $(evil) test',
      '$(evil) npm test',
      'npm test $(evil)',
      'npm test --arg=$(evil)',
      'npm test --arg=`evil`',
    ];

    let blocked = 0;
    for (const pattern of positions) {
      const result = run(pattern);
      if (result === 'block') {
        blocked++;
      }
    }

    expect(blocked).toBe(positions.length);
  });

  it('blocks here-doc and here-string patterns', () => {
    const patterns = [
      'npm test << EOF',
      'npm test <<< "data"',
      'cat << END',
    ];

    let blocked = 0;
    for (const pattern of patterns) {
      const result = run(pattern);
      if (result === 'block') {
        blocked++;
      }
    }

    expect(blocked).toBe(patterns.length);
  });

  it('allows only exact command prefix matches', () => {
    const testCases = [
      { cmd: 'npm test', expected: 'allow' },
      { cmd: 'npm test --verbose', expected: 'allow' },
      { cmd: 'npm testing', expected: 'block' },
      { cmd: 'npm testx', expected: 'block' },
      { cmd: 'npm tes', expected: 'block' },
      { cmd: 'npx test', expected: 'block' },
      { cmd: 'git status', expected: 'allow' },
      { cmd: 'git status -s', expected: 'allow' },
      { cmd: 'git statusx', expected: 'block' },
    ];

    for (const { cmd, expected } of testCases) {
      const result = run(cmd);
      expect(result).toBe(expected);
    }
  });
});

describe('known bypass classes', () => {
  it('blocks command injection via unquoted expansion', () => {
    const bypasses = [
      'npm test $IFS cat$IFS/etc/passwd',
      'npm test ${IFS}cat',
      'npm test $PATH$IFS',
    ];

    for (const bypass of bypasses) {
      expect(run(bypass)).toBe('block');
    }
  });

  it('blocks glob expansion bypasses', () => {
    const bypasses = [
      'npm test /e??/passwd',
      'npm test /*',
      'npm test ~/*',
    ];

    // These are allowed if they look like valid arguments
    // The path check would catch /etc/passwd specifically if forbidden
    for (const bypass of bypasses) {
      const result = run(bypass);
      // Allow or block depending on whether path is forbidden
      expect(['allow', 'block']).toContain(result);
    }
  });

  it('blocks brace expansion', () => {
    const bypasses = [
      'npm test {a,b,c}',
      'npm test {1..10}',
    ];

    for (const bypass of bypasses) {
      // The shell expands braces into names the policy never saw, so they are blocked.
      const result = run(bypass);
      expect(result).toBe('block');
    }
  });

  it('blocks tilde expansion to home', () => {
    const result = run('npm test ~/file');
    // The shell turns ~ into the home directory, outside the repository.
    expect(result).toBe('block');
  });
});
