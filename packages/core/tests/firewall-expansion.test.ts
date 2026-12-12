// Shell expansions that can reach forbidden files or hide characters are blocked in allowed commands.
import { describe, it, expect } from 'vitest';
import { evaluateToolCall } from '../src/runtime/engine.js';

const config: any = {
  org: { name: 't' },
  tools: { allow: ['bash'] },
  commands: { allowed: ['npm test', 'git status'] },
  paths: { forbidden: ['.env', '**/secrets/**', '*.pem'] },
};
const run = (command: string) => evaluateToolCall(config, { agent: 'a', tool: 'bash', args: { command } }).action;

describe('shell expansions in allowed commands', () => {
  it.each([
    ['tilde to the home directory', 'npm test ~/.ssh/id_rsa'],
    ['glob that can expand to .env', 'npm test -- .e*'],
    ['question mark glob', 'npm test -- .en?'],
    ['bracket glob', 'npm test -- .[e]nv'],
    ['brace expansion', 'npm test -- {.env,x}'],
    ['ANSI-C quoting hides a dot', "npm test -- $'\\x2eenv'"],
    ['locale quoting', 'npm test -- $"x"'],
    ['positional parameter', 'npm test $1'],
    ['special parameter', 'npm test $@'],
    ['variable inside double quotes', 'npm test "$HOME/.ssh"'],
    ['non breaking space is not a separator in bash', 'npm test x'],
    ['carriage return then newline', 'npm test\r\nrm -rf /'],
    ['path in a flag value', 'npm test --config=.env'],
    ['nested secret in a flag value', 'npm test -c=a/secrets/b.json'],
  ])('blocks %s', (_name, cmd) => {
    expect(run(cmd)).toBe('block');
  });

  it.each([
    ['plain allowed command', 'npm test'],
    ['tab between words', 'npm\ttest'],
    ['quoted glob is literal', "npm test -- 'src/*.test.ts'"],
    ['safe flag value', 'npm test --reporter=dot'],
    ['stderr to stdout', 'npm test 2>&1'],
  ])('allows %s', (_name, cmd) => {
    expect(run(cmd)).toBe('allow');
  });
});
