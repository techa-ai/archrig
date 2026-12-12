// Tool firewall: evaluates tool calls against policy (AR-GOV-03, AR-DEF-05).

import type { MergedConfig } from '../types.js';
import type { ToolCall, ToolVerdict } from './contracts.js';
import { matchGlob } from './glob.js';
import { scanSecrets } from './secrets.js';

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

function toolNames(tool: string): string[] {
  const parts = tool.split('__');
  const names = parts.length >= 3 && parts[0] === 'mcp' ? [tool, parts.slice(2).join('__')] : [tool];
  return [...names, ...(TOOL_ALIASES[tool] ?? [])];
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

  return {
    action: ctx.action,
    reasons: ctx.reasons,
    controls: Array.from(ctx.controls),
    approvalAction: ctx.approvalAction
  };
}

/** Check path-like arguments against forbidden paths. */
function checkPathArgs(config: MergedConfig, call: ToolCall, ctx: EvalContext): void {
  const pathKeys = ['file_path', 'path', 'paths', 'file', 'filename', 'target', 'cwd', 'notebook_path'];

  for (const key of pathKeys) {
    const value = call.args[key];
    if (!value) continue;

    const paths = Array.isArray(value) ? value : [value];

    for (const p of paths) {
      if (typeof p !== 'string') continue;

      // Check for path traversal
      if (p.includes('..')) {
        ctx.action = 'block';
        ctx.reasons.push(`Path ${p} contains .. escape sequence`);
        ctx.controls.add('AR-GOV-03');
        continue;
      }

      // Check forbidden paths
      if (config.paths?.forbidden) {
        for (const pattern of config.paths.forbidden) {
          // Match full path or basename
          const basename = p.split('/').pop() || '';
          // Case-insensitive: macOS and Windows treat .ENV and .env as the same file.
          const lp = pattern.toLowerCase();
          if (matchGlob(lp, p.toLowerCase()) || matchGlob(lp, basename.toLowerCase())) {
            ctx.action = 'block';
            ctx.reasons.push(`Path ${p} matches forbidden pattern ${pattern}`);
            ctx.controls.add('AR-GOV-03');
            break;
          }
        }
      }
    }
  }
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

  if (!command) return;

  // Check allowed list
  if (config.commands?.allowed && config.commands.allowed.length > 0) {
    let allowed = false;

    for (const allowedCmd of config.commands.allowed) {
      // Exact match or allowed command followed by space and args
      if (command === allowedCmd || command.startsWith(allowedCmd + ' ')) {
        allowed = true;
        break;
      }
    }

    if (!allowed) {
      ctx.action = 'block';
      ctx.reasons.push(`Command not in allowed list: ${command.split(' ')[0]}`);
      ctx.controls.add('AR-GOV-03');
      return;
    }
  }

  // Shell control characters let one allowed command start another, so any of them blocks.
  // Only harmless stream redirects (2>&1 and to /dev/null) are accepted.
  const unsafe = shellControl(command);
  if (unsafe) {
    ctx.action = 'block';
    ctx.reasons.push(`Command contains chaining or shell control: ${unsafe}`);
    ctx.controls.add('AR-GOV-03');
    return;
  }

  // Check for redirects to forbidden paths
  if (config.paths?.forbidden) {
    const redirectMatch = command.match(/>\s*([^\s;|&]+)/);
    if (redirectMatch) {
      const redirectPath = redirectMatch[1];
      for (const pattern of config.paths.forbidden) {
        if (matchGlob(pattern.toLowerCase(), redirectPath.toLowerCase())) {
          ctx.action = 'block';
          ctx.reasons.push(`Command redirects to forbidden path: ${redirectPath}`);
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
