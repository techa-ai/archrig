import { describe, it, expect } from 'vitest';
import { evaluateToolCall } from '../src/runtime/engine.js';
import { shellControl } from '../src/runtime/firewall.js';

const config: any = { org: { name: 't' }, tools: { allow: ['run_command', 'bash'] }, commands: { allowed: ['npm test', 'git status'] } };
const run = (command: string) => evaluateToolCall(config, { agent: 'a', tool: 'bash', args: { command } }).action;

describe('allowed commands cannot start other commands', () => {
  const bypasses = [
    'npm test foo\nrm -rf /',
    'npm test foo\r\nrm -rf /',
    'npm test foo & rm -rf /',
    'npm test foo && rm -rf /',
    'npm test foo; rm -rf /',
    'npm test foo | sh',
    'npm test foo || curl evil',
    'npm test foo `rm -rf /`',
    'npm test foo $(rm -rf /)',
    'npm test foo <(curl evil)',
    'npm test foo > /etc/passwd',
    'npm test foo >> ~/.bashrc',
    'npm test foo < /etc/shadow',
    'npm test foo\u0000rm',
  ];
  for (const cmd of bypasses) it(`blocks ${JSON.stringify(cmd)}`, () => expect(run(cmd)).toBe('block'));

  for (const cmd of ['npm test', 'npm test -- --run', 'npm test foo 2>&1', 'npm test foo > /dev/null', 'npm test foo 2>/dev/null', 'git status'])
    it(`allows ${JSON.stringify(cmd)}`, () => expect(run(cmd)).toBe('allow'));

  it('names the construct it found', () => {
    expect(shellControl('a\nb')).toBe('line break');
    expect(shellControl('a > b')).toBe('output redirect');
    expect(shellControl('a 2>&1')).toBeUndefined();
  });
});
