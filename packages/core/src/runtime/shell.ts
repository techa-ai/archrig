// POSIX shell tokenizer for secure command parsing.
// Understands quotes, escapes, and detects code execution constructs.

export interface ShellToken {
  type: 'word' | 'operator' | 'assignment' | 'redirect';
  value: string;
  raw: string;
}

export interface ShellParse {
  tokens: ShellToken[];
  argv: string[];
  constructs: string[];
}

const OPERATORS = new Set(['&', '&&', '|', '||', ';', '\n', '$(', '`', '<(', '>(']);
const REDIRECT_OPS = new Set(['>', '>>', '<', '<<', '>&', '<&', '>|', '<>']);

/**
 * Parse a shell command string into tokens and detect dangerous constructs.
 * Fails closed: returns constructs=['parse_error'] on unbalanced quotes or unknown syntax.
 */
export function parseShell(command: string): ShellParse {
  const tokens: ShellToken[] = [];
  const constructs: string[] = [];
  let i = 0;

  while (i < command.length) {
    const char = command[i];

    // Skip whitespace
    if (char === ' ' || char === '\t') {
      i++;
      continue;
    }

    // Newline is an operator
    if (char === '\n') {
      constructs.push('newline');
      tokens.push({ type: 'operator', value: '\n', raw: '\n' });
      i++;
      continue;
    }

    // Operators: &, &&, |, ||, ;
    if (char === '&') {
      if (command[i + 1] === '&') {
        constructs.push('&&');
        tokens.push({ type: 'operator', value: '&&', raw: '&&' });
        i += 2;
      } else {
        constructs.push('&');
        tokens.push({ type: 'operator', value: '&', raw: '&' });
        i++;
      }
      continue;
    }

    if (char === '|') {
      if (command[i + 1] === '|') {
        constructs.push('||');
        tokens.push({ type: 'operator', value: '||', raw: '||' });
        i += 2;
      } else {
        constructs.push('|');
        tokens.push({ type: 'operator', value: '|', raw: '|' });
        i++;
      }
      continue;
    }

    if (char === ';') {
      constructs.push(';');
      tokens.push({ type: 'operator', value: ';', raw: ';' });
      i++;
      continue;
    }

    // Redirects: check for N>&M pattern first (like 2>&1)
    if (char === '>' || char === '<' || /\d/.test(char)) {
      let start = i;
      let fdPrefix = '';

      // Check for file descriptor prefix (e.g., 2>)
      if (/\d/.test(char)) {
        fdPrefix = char;
        i++;
        if (i >= command.length || (command[i] !== '>' && command[i] !== '<')) {
          // Not a redirect, back up and parse as word
          i = start;
          const wordResult = parseWord(command, i);
          if (!wordResult.ok) {
            constructs.push('parse_error');
            return { tokens, argv: [], constructs };
          }
          tokens.push({ type: 'word', value: wordResult.value, raw: command.substring(i, wordResult.endIndex) });
          i = wordResult.endIndex;
          continue;
        }
      }

      if (char !== '>' && char !== '<' && fdPrefix === '') {
        // Should not reach here
        const wordResult = parseWord(command, i);
        if (!wordResult.ok) {
          constructs.push('parse_error');
          return { tokens, argv: [], constructs };
        }
        tokens.push({ type: 'word', value: wordResult.value, raw: command.substring(i, wordResult.endIndex) });
        i = wordResult.endIndex;
        continue;
      }

      let redirectChar = command[i];
      if (fdPrefix === '' && (redirectChar !== '>' && redirectChar !== '<')) {
        // Not a redirect
        const wordResult = parseWord(command, i);
        if (!wordResult.ok) {
          constructs.push('parse_error');
          return { tokens, argv: [], constructs };
        }
        tokens.push({ type: 'word', value: wordResult.value, raw: command.substring(i, wordResult.endIndex) });
        i = wordResult.endIndex;
        continue;
      }

      let op = fdPrefix + redirectChar;
      i++;

      if (command[i] === redirectChar) {
        op += redirectChar;
        i++;
      } else if (redirectChar === '>' && command[i] === '|') {
        op += '|';
        i++;
      } else if (redirectChar === '<' && command[i] === '>') {
        op += '>';
        i++;
      } else if (command[i] === '&') {
        op += '&';
        i++;
      }

      // Process substitution: <( or >(
      if ((op === '<' || op === '>') && command[i] === '(') {
        constructs.push('process_substitution');
        tokens.push({ type: 'operator', value: op + '(', raw: command.substring(start, i + 1) });
        i++;
        continue;
      }

      tokens.push({ type: 'redirect', value: op, raw: command.substring(start, i) });

      // Skip whitespace after redirect
      while (i < command.length && (command[i] === ' ' || command[i] === '\t')) {
        i++;
      }

      // Parse redirect target (may be a file descriptor like 1 or a path)
      const targetResult = parseWord(command, i);
      if (!targetResult.ok) {
        constructs.push('parse_error');
        return { tokens, argv: [], constructs };
      }

      const target = targetResult.value;
      tokens.push({ type: 'word', value: target, raw: command.substring(i, targetResult.endIndex) });

      // Check if redirect is safe
      if (!isSafeRedirect(op, target)) {
        constructs.push('redirect');
      }

      i = targetResult.endIndex;
      continue;
    }

    // Parse word (could be assignment, command, or argument)
    const wordResult = parseWord(command, i);
    // A word that does not advance would loop forever; fail closed instead.
    if (!wordResult.ok || wordResult.endIndex <= i) {
      constructs.push('parse_error');
      return { tokens, argv: [], constructs };
    }

    const word = wordResult.value;
    const raw = command.substring(i, wordResult.endIndex);

    // Check for backticks or $( in the word
    if (wordResult.hasBacktick) {
      constructs.push('backtick');
    }
    if (wordResult.hasCommandSub) {
      constructs.push('$(');
    }
    for (const c of wordResult.extra ?? []) if (!constructs.includes(c)) constructs.push(c);
    if (wordResult.hasExpansion) {
      constructs.push('${...}');
    }

    // Check if it is an assignment (VAR=value)
    if (tokens.length === 0 || tokens[tokens.length - 1].type === 'operator') {
      const eqIndex = word.indexOf('=');
      if (eqIndex > 0 && /^[A-Za-z_][A-Za-z0-9_]*$/.test(word.substring(0, eqIndex))) {
        constructs.push('env_assignment');
        tokens.push({ type: 'assignment', value: word, raw });
        i = wordResult.endIndex;
        continue;
      }
    }

    // Check for special built-ins that execute code
    if (word === 'eval' || word === 'exec') {
      constructs.push(word);
    }

    tokens.push({ type: 'word', value: word, raw });
    i = wordResult.endIndex;
  }

  // Build argv from word tokens only (skip operators, redirects, assignments)
  const argv: string[] = [];
  let seenCommand = false;
  for (const token of tokens) {
    if (token.type === 'word') {
      if (!seenCommand) {
        // First word after operators/assignments is the command
        if (tokens.slice(0, tokens.indexOf(token)).every(t => t.type === 'assignment' || t.type === 'operator')) {
          seenCommand = true;
        }
      }
      if (seenCommand) {
        argv.push(token.value);
      }
    }
  }

  return { tokens, argv, constructs };
}

interface WordResult {
  ok: boolean;
  value: string;
  endIndex: number;
  hasBacktick: boolean;
  hasCommandSub: boolean;
  hasExpansion: boolean;
  /** Other expansions the shell would perform: tilde, glob, brace, ANSI-C quoting. */
  extra?: string[];
}

/**
 * Parse a single word, handling quotes and escapes.
 */
function parseWord(command: string, start: number): WordResult {
  let i = start;
  let value = '';
  let hasBacktick = false;
  let hasCommandSub = false;
  let hasExpansion = false;
  const extra: string[] = [];

  while (i < command.length) {
    const char = command[i];

    // Tilde expansion at the start of a word reaches the home directory.
    if (char === '~' && i === start) extra.push('tilde_expansion');
    // Unquoted glob and brace characters expand to file names the policy never saw.
    if (char === '*' || char === '?' || char === '[') extra.push('glob');
    if (char === '{' && /^\{[^}\s]*(,|\.\.)[^}\s]*\}/.test(command.slice(i))) extra.push('brace_expansion');
    // $'...' and $"..." quoting decode escapes, so the text can hide any character.
    if (char === '$' && (command[i + 1] === "'" || command[i + 1] === '"')) extra.push('ansi_c_quoting');

    // End of word at unquoted whitespace or operator
    // Only space, tab and newline split words in bash. Other Unicode spaces are part of the word.
    if (char === ' ' || char === '\t' || char === '\n' || char === '&' || char === '|' || char === ';' || char === '>' || char === '<') {
      break;
    }

    // Single quote: literal until closing quote
    if (char === "'") {
      i++;
      while (i < command.length && command[i] !== "'") {
        value += command[i];
        i++;
      }
      if (i >= command.length) {
        // Unbalanced quote
        return { ok: false, value: '', endIndex: i, hasBacktick: false, hasCommandSub: false, hasExpansion: false };
      }
      i++; // Skip closing quote
      continue;
    }

    // Double quote: interpret escapes and detect $( and backticks
    if (char === '"') {
      i++;
      while (i < command.length && command[i] !== '"') {
        const dchar = command[i];
        if (dchar === '\\' && i + 1 < command.length) {
          const next = command[i + 1];
          if (next === '"' || next === '\\' || next === '$' || next === '`' || next === '\n') {
            value += next;
            i += 2;
            continue;
          }
        }
        if (dchar === '`') {
          hasBacktick = true;
        }
        if (dchar === '$' && command[i + 1] === '(') {
          hasCommandSub = true;
        }
        if (dchar === '$' && command[i + 1] === '{') {
          hasExpansion = true;
        }
        if (dchar === '$' && /[A-Za-z0-9_@*#?$!-]/.test(command[i + 1] ?? '')) {
          hasExpansion = true;
        }
        value += dchar;
        i++;
      }
      if (i >= command.length) {
        // Unbalanced quote
        return { ok: false, value: '', endIndex: i, hasBacktick: false, hasCommandSub: false, hasExpansion: false };
      }
      i++; // Skip closing quote
      continue;
    }

    // Backslash escape
    if (char === '\\' && i + 1 < command.length) {
      value += command[i + 1];
      i += 2;
      continue;
    }

    // Backtick outside quotes
    if (char === '`') {
      hasBacktick = true;
      value += char;
      i++;
      continue;
    }

    // Command substitution outside quotes
    if (char === '$' && command[i + 1] === '(') {
      hasCommandSub = true;
      value += '$(';
      i += 2;
      continue;
    }

    // Variable expansion: ${VAR} or $VAR
    if (char === '$') {
      if (command[i + 1] === '{') {
        hasExpansion = true;
        value += '${';
        i += 2;
        continue;
      } else if (i + 1 < command.length && /[A-Za-z0-9_@*#?$!-]/.test(command[i + 1])) {
        // $VAR form
        hasExpansion = true;
        value += '$';
        i++;
        continue;
      }
    }

    // Regular character
    value += char;
    i++;
  }

  return { ok: true, value, endIndex: i, hasBacktick, hasCommandSub, hasExpansion, extra };
}

/**
 * Check if a redirect is harmless. Only 2>&1, 1>&2 and redirects to /dev/null are safe.
 */
function isSafeRedirect(op: string, target: string): boolean {
  // 2>&1 or 1>&2 (file descriptor redirects)
  if (op === '2>&' && target === '1') return true;
  if (op === '1>&' && target === '2') return true;
  if (op === '>&' && target === '1') return true; // >&1 without fd prefix
  if (op === '>&' && target === '2') return true; // >&2 without fd prefix

  // Redirects to /dev/null
  if (op === '>' || op === '>>' || op === '2>' || op === '1>') {
    return target === '/dev/null';
  }

  if (op === '<' || op === '2<' || op === '1<') {
    return target === '/dev/null';
  }

  return false;
}

/**
 * Check if two command prefixes match, considering quote normalization.
 * Returns true if parsed argv of candidate starts with parsed argv of allowed.
 */
export function matchCommandPrefix(allowed: string, candidate: string): boolean {
  const allowedParse = parseShell(allowed);
  const candidateParse = parseShell(candidate);

  // If either has parse errors or dangerous constructs, fail
  if (allowedParse.constructs.length > 0 || candidateParse.constructs.length > 0) {
    return false;
  }

  const allowedArgv = allowedParse.argv;
  const candidateArgv = candidateParse.argv;

  // Empty command is not allowed
  if (candidateArgv.length === 0) {
    return false;
  }

  if (candidateArgv.length < allowedArgv.length) {
    return false;
  }

  for (let i = 0; i < allowedArgv.length; i++) {
    if (allowedArgv[i] !== candidateArgv[i]) {
      return false;
    }
  }

  return true;
}
