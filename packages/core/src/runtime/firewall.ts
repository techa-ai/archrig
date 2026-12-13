// Tool firewall: evaluates tool calls against policy (AR-GOV-03, AR-DEF-05).

import type { MergedConfig } from '../types.js';
import type { ToolCall, ToolVerdict } from './contracts.js';
import { matchGlob } from './glob.js';
import { scanSecrets } from './secrets.js';
import { parseShell, matchCommandPrefix } from './shell.js';
import { checkInstall } from '../watch/blocklist.js';
import { canonicalizePath, escapesRoot } from './paths.js';
import { checkAgent, scopeReasons, pathValues } from '../identity/register.js';

interface EvalContext {
  reasons: string[];
  controls: Set<string>;
  action: 'allow' | 'block' | 'approve';
  approvalAction?: string;
}

/** Shell-like tools that execute commands. */
const SHELL_TOOLS = new Set(['Bash', 'bash', 'shell', 'exec', 'run_command', 'terminal']);

/** High-risk action keywords. */
const ACTION_KEYWORDS = {
  payment: ['pay', 'charge', 'transfer', 'refund', 'invoice'],
  delete: ['delete', 'drop', 'remove', 'rm', 'truncate', 'destroy'],
  send: ['send', 'email', 'post', 'publish', 'message', 'sms'],
  deploy: ['deploy', 'release', 'push']
};

/** Names a tool can be matched by: the full name and, for MCP tools (mcp__server__tool), the bare tool name. */
/**
 * Cross agent tool names. A policy written once uses these names, and each agent's own tool
 * names count as the same tool: read_file covers Claude Code Read, Glob and Grep, and so on.
 */
const TOOL_ALIASES: Record<string, string[]> = {
  read: ['read_file'], glob: ['read_file', 'list_files'], grep: ['read_file', 'search_files'],
  write: ['write_file'], edit: ['write_file', 'edit_file'], multiedit: ['write_file', 'edit_file'], notebookedit: ['write_file', 'edit_file'],
  bash: ['run_command', 'shell'],
};

export function toolNames(tool: string): string[] {
  const parts = tool.split('__');
  const names = parts.length >= 3 && parts[0] === 'mcp' ? [tool, parts.slice(2).join('__')] : [tool];
  return [...names, ...(TOOL_ALIASES[tool.toLowerCase()] ?? [])];
}

function matchesAny(pattern: string, tool: string): boolean {
  return toolNames(tool).some((n) => matchGlob(pattern, n));
}

/** Split a tool name into lower case words: send_email, sendEmail, send-email all give [send, email]. */
function toolWords(tool: string): string[] {
  const parts = tool.split('__');
  const bare = parts.length >= 3 && parts[0] === 'mcp' ? parts.slice(2).join('__') : tool;
  return bare.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

/**
 * Evaluate a tool call against policy.
 * Precedence: block > approve > allow.
 */
export function evaluateToolCall(config: MergedConfig, call: ToolCall): ToolVerdict {
  const ctx: EvalContext = {
    reasons: [],
    controls: new Set(),
    action: 'allow',
    approvalAction: undefined
  };

  // Check deny list (AR-GOV-03)
  if (config.tools?.deny) {
    for (const pattern of config.tools.deny) {
      if (matchesAny(pattern, call.tool)) {
        ctx.action = 'block';
        ctx.reasons.push(`Tool ${call.tool} matches deny pattern ${pattern}`);
        ctx.controls.add('AR-GOV-03');
        break;
      }
    }
  }

  // Check allow list (AR-GOV-03)
  if (config.tools?.allow && config.tools.allow.length > 0) {
    let allowed = false;
    for (const pattern of config.tools.allow) {
      if (matchesAny(pattern, call.tool)) {
        allowed = true;
        break;
      }
    }

    if (!allowed && ctx.action !== 'block') {
      ctx.action = 'block';
      ctx.reasons.push(`Tool ${call.tool} not in allow list`);
      ctx.controls.add('AR-GOV-03');
    }
  }

  // Check approval tools (AR-DEF-05)
  if (config.approvals?.tools) {
    for (const pattern of config.approvals.tools) {
      if (matchesAny(pattern, call.tool)) {
        if (ctx.action !== 'block') {
          ctx.action = 'approve';
          ctx.reasons.push(`Tool ${call.tool} requires approval`);
          ctx.controls.add('AR-DEF-05');
        }
        break;
      }
    }
  }

  // Check approval actions by keyword (AR-DEF-05)
  // No list configured means every category needs approval (fail safe); an explicit list narrows it.
  const configuredActions = new Set<string>(config.approvals?.actions ?? Object.keys(ACTION_KEYWORDS));
  const words = toolWords(call.tool);
  for (const [action, keywords] of Object.entries(ACTION_KEYWORDS)) {
    if (!configuredActions.has(action)) continue;
    if (keywords.some(kw => words.includes(kw))) {
      if (ctx.action !== 'block') {
        ctx.action = 'approve';
        ctx.approvalAction = action;
        ctx.reasons.push(`Tool ${call.tool} performs ${action} action`);
        ctx.controls.add('AR-DEF-05');
      }
      break;
    }
  }

  // Check path arguments
  checkPathArgs(config, call, ctx);

  // Check shell commands
  if (SHELL_TOOLS.has(call.tool)) {
    checkShellCommand(config, call, ctx);
    checkWatchInstall(config, call, ctx);
  }

  // Check path arguments in shell commands
  if (SHELL_TOOLS.has(call.tool)) {
    checkShellCommandPaths(config, call, ctx);
  }

  // Check for secrets in arguments (AR-DEF-06)
  for (const [key, value] of Object.entries(call.args)) {
    if (typeof value === 'string') {
      const findings = scanSecrets(config, value);
      if (findings.length > 0) {
        ctx.action = 'block';
        ctx.reasons.push(`Argument ${key} contains secret: ${findings[0].rule}`);
        ctx.controls.add('AR-DEF-06');
      }
    }
  }

  // AI agent register and task scope (ISM-2134, ISM-2157): the call must also be inside the
  // agent's register entry and the task in its token. Both can only narrow, never widen.
  const reg = checkAgent(config, call.agent);
  const scoped = reg.ok ? scopeReasons(reg.entry, call.task, call.tool, call.args) : [reg.reason!];
  if (scoped.length > 0) {
    ctx.action = 'block';
    ctx.reasons.push(...scoped);
    ctx.controls.add('AR-DEF-01');
  }

  return {
    action: ctx.action,
    reasons: ctx.reasons,
    controls: Array.from(ctx.controls),
    approvalAction: ctx.approvalAction
  };
}

/** Check path-like arguments against forbidden paths. */
function checkPathArgs(config: MergedConfig, call: ToolCall, ctx: EvalContext): void {
  const root = process.cwd();

  // Path values at any depth, so nested shapes like edits[].file_path are checked too.
  {
    for (const p of pathValues(call.args)) {
      if (typeof p !== 'string') continue;

      // Check for path traversal
      if (p.includes('..')) {
        ctx.action = 'block';
        ctx.reasons.push(`Path ${p} contains .. escape sequence`);
        ctx.controls.add('AR-GOV-03');
        continue;
      }

      // Canonicalize path
      const canonical = canonicalizePath(p, root);
      if (canonical.error) {
        ctx.action = 'block';
        ctx.reasons.push(`Path ${p} invalid: ${canonical.error}`);
        ctx.controls.add('AR-GOV-03');
        continue;
      }

      // Check if path escapes root (for relative paths only; absolute paths allowed if not forbidden)
      if (escapesRoot(p, root) && !p.startsWith('/')) {
        ctx.action = 'block';
        ctx.reasons.push(`Path ${p} escapes repository root`);
        ctx.controls.add('AR-GOV-03');
        continue;
      }

      // Check forbidden paths against both given and real paths
      if (config.paths?.forbidden) {
        const pathsToCheck = [canonical.given];
        if (canonical.real) {
          pathsToCheck.push(canonical.real);
        }

        for (const checkPath of pathsToCheck) {
          for (const pattern of config.paths.forbidden) {
            const base = checkPath.split('/').pop() || '';
            const lowerPattern = pattern.toLowerCase();
            const lowerPath = checkPath.toLowerCase();
            const lowerBase = base.toLowerCase();

            // Convert absolute path to relative for pattern matching
            let relativePath = p; // Start with original
            if (checkPath.startsWith(root + '/')) {
              relativePath = checkPath.substring(root.length + 1);
            } else if (checkPath === root) {
              relativePath = '.';
            }
            const lowerRelPath = relativePath.toLowerCase();

            // If pattern has no slash, match basename only; otherwise match full path
            let matches = false;
            if (pattern.includes('/')) {
              // Pattern with slash: match against relative path
              matches = matchGlob(lowerPattern, lowerRelPath);

              // Also try matching if path starts with the pattern prefix
              // For example: secrets/* should match secrets/api-key.txt
              if (!matches) {
                // Check if path is under the pattern directory
                const patternParts = lowerPattern.split('/');
                const relPathParts = lowerRelPath.split('/');

                // Match each part
                let allMatch = true;
                for (let i = 0; i < patternParts.length && i < relPathParts.length; i++) {
                  if (!matchGlob(patternParts[i], relPathParts[i])) {
                    allMatch = false;
                    break;
                  }
                }

                if (allMatch && relPathParts.length >= patternParts.length) {
                  matches = true;
                }
              }
            } else {
              // Pattern without slash: match basename
              matches = matchGlob(lowerPattern, lowerBase);
            }

            if (matches) {
              ctx.action = 'block';
              ctx.reasons.push(`Path ${p} matches forbidden pattern ${pattern}`);
              ctx.controls.add('AR-GOV-03');
              break;
            }
          }
          if (ctx.action === 'block') break;
        }
      }
    }
  }
}

/** Installs of packages ArchRig Watch has learned are malware (AR-WCH-09). */
function checkWatchInstall(config: MergedConfig, call: ToolCall, ctx: EvalContext): void {
  const command = typeof call.args.command === 'string' ? call.args.command : typeof call.args.cmd === 'string' ? call.args.cmd : undefined;
  if (!command) return;
  const hit = checkInstall(command, config._watchBlocklist);
  if (!hit) return;
  ctx.controls.add('AR-WCH-09');
  ctx.reasons.push(hit.reason);
  if (hit.action === 'block') ctx.action = 'block';
  else if (ctx.action !== 'block') { ctx.action = 'approve'; ctx.approvalAction = ctx.approvalAction || 'install'; }
}

/** Check shell commands against allowed list and dangerous patterns. */
function checkShellCommand(config: MergedConfig, call: ToolCall, ctx: EvalContext): void {
  const commandKeys = ['command', 'cmd'];
  let command: string | undefined;

  for (const key of commandKeys) {
    if (typeof call.args[key] === 'string') {
      command = call.args[key] as string;
      break;
    }
  }

  if (!command || command.trim() === '') {
    if (command === '') {
      ctx.action = 'block';
      ctx.reasons.push('Command is empty');
      ctx.controls.add('AR-GOV-03');
    }
    return;
  }

  // Parse the command to detect dangerous constructs
  const parsed = parseShell(command);

  // Block empty commands
  if (parsed.argv.length === 0) {
    ctx.action = 'block';
    ctx.reasons.push('Command is empty');
    ctx.controls.add('AR-GOV-03');
    return;
  }

  // Block any command with dangerous constructs
  if (parsed.constructs.length > 0) {
    ctx.action = 'block';
    ctx.reasons.push(`Command contains dangerous construct: ${parsed.constructs[0]}`);
    ctx.controls.add('AR-GOV-03');
    return;
  }

  // Check allowed list using quote-aware matching
  if (config.commands?.allowed && config.commands.allowed.length > 0) {
    let allowed = false;

    for (const allowedCmd of config.commands.allowed) {
      if (matchCommandPrefix(allowedCmd, command)) {
        allowed = true;
        break;
      }
    }

    if (!allowed) {
      ctx.action = 'block';
      ctx.reasons.push(`Command not in allowed list: ${parsed.argv[0] || command.split(' ')[0]}`);
      ctx.controls.add('AR-GOV-03');
      return;
    }
  }

  // Legacy check for any control characters missed by parser (defense in depth)
  const unsafe = shellControl(command);
  if (unsafe) {
    ctx.action = 'block';
    ctx.reasons.push(`Command contains chaining or shell control: ${unsafe}`);
    ctx.controls.add('AR-GOV-03');
    return;
  }
}

/**
 * Check if arguments of an allowed command contain forbidden paths.
 * Conservative rule: any argument that looks like a path (starts with /, ./, or contains
 * forbidden basename) is checked against forbidden patterns.
 */
function checkShellCommandPaths(config: MergedConfig, call: ToolCall, ctx: EvalContext): void {
  if (!config.paths?.forbidden || ctx.action === 'block') return;

  const commandKeys = ['command', 'cmd'];
  let command: string | undefined;

  for (const key of commandKeys) {
    if (typeof call.args[key] === 'string') {
      command = call.args[key] as string;
      break;
    }
  }

  if (!command) return;

  const parsed = parseShell(command);
  const root = process.cwd();

  // Check each argument that looks like a path. For --flag=value and -f=value the value is
  // checked too, so --output=.env is caught like a bare .env.
  const args = parsed.argv.slice(1).flatMap((a) => {
    const m = /^--?[A-Za-z0-9][\w.-]*=(.+)$/.exec(a);
    return m ? [a, m[1]] : [a];
  });
  for (const arg of args) {

    // Conservative: check if it looks like a path or matches a forbidden basename
    const looksLikePath = arg.startsWith('/') || arg.startsWith('./') || arg.startsWith('../') || arg.includes('/');
    const matchesForbiddenBasename = config.paths.forbidden.some(pattern => {
      if (!pattern.includes('/')) {
        const argBase = arg.split('/').pop() || arg;
        return matchGlob(pattern.toLowerCase(), argBase.toLowerCase());
      }
      return false;
    });

    if (!looksLikePath && !matchesForbiddenBasename) {
      continue;
    }

    // Canonicalize and check
    const canonical = canonicalizePath(arg, root);
    if (canonical.error) {
      continue; // Not a valid path, skip
    }

    const pathsToCheck = [canonical.given];
    if (canonical.real) {
      pathsToCheck.push(canonical.real);
    }

    for (const checkPath of pathsToCheck) {
      for (const pattern of config.paths.forbidden) {
        const base = checkPath.split('/').pop() || '';
        const lowerPattern = pattern.toLowerCase();
        const lowerPath = checkPath.toLowerCase();
        const lowerBase = base.toLowerCase();

        // Convert absolute path to relative for pattern matching
        let relativePath = arg; // Start with original
        if (checkPath.startsWith(root + '/')) {
          relativePath = checkPath.substring(root.length + 1);
        } else if (checkPath === root) {
          relativePath = '.';
        }
        const lowerRelPath = relativePath.toLowerCase();

        let matches = false;
        if (pattern.includes('/')) {
          // Pattern with slash: match against relative path
          matches = matchGlob(lowerPattern, lowerRelPath);

          // Also try matching if path starts with the pattern prefix
          if (!matches) {
            const patternParts = lowerPattern.split('/');
            const relPathParts = lowerRelPath.split('/');

            let allMatch = true;
            for (let i = 0; i < patternParts.length && i < relPathParts.length; i++) {
              if (!matchGlob(patternParts[i], relPathParts[i])) {
                allMatch = false;
                break;
              }
            }

            if (allMatch && relPathParts.length >= patternParts.length) {
              matches = true;
            }
          }
        } else {
          // Pattern without slash: match basename
          matches = matchGlob(lowerPattern, lowerBase);
        }

        if (matches) {
          ctx.action = 'block';
          ctx.reasons.push(`Command argument ${arg} matches forbidden pattern ${pattern}`);
          ctx.controls.add('AR-GOV-03');
          return;
        }
      }
    }
  }
}

const SAFE_REDIRECTS = /(?:^|\s)(?:[12]?>>?\s*\/dev\/null|2>&1)(?=\s|$)/g;
const CONTROL: Array<[RegExp, string]> = [
  [/[\n\r\u0000]/, 'line break'],
  [/;/, ';'],
  [/&/, '&'],
  [/\|/, '|'],
  [/`/, '`'],
  [/\$\(/, '$('],
  [/[<>]\(/, 'process substitution'],
  [/>/, 'output redirect'],
  [/</, 'input redirect'],
];

/** The first shell control construct in a command, or undefined when there is none. */
export function shellControl(command: string): string | undefined {
  const rest = command.replace(SAFE_REDIRECTS, ' ');
  for (const [re, name] of CONTROL) if (re.test(rest)) return name;
  return undefined;
}
