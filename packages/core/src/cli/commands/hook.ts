import { join } from 'path';
import { loadConfig } from '../../policy/loader.js';
import { findConfig } from '../util.js';
import { mergeLayers } from '../../policy/merger.js';
import { decideClaudeHook, ClaudeHookInput } from '../../hooks/claude.js';
import { findRepoRoot } from '../util.js';

export async function run(args: string[]): Promise<void> {
  const command = args[0];

  if (command === 'claude') {
    // Fail closed: Claude Code runs the tool after most hook errors, but exit code 2 blocks it.
    try {
      await runClaudeHook();
    } catch (err) {
      console.error(`ArchRig blocked this action because the hook failed: ${(err as Error).message}`);
      process.exit(2);
    }
  } else {
    console.error(`Unknown hook: ${command}`);
    process.exit(1);
  }
}

async function runClaudeHook(): Promise<void> {
  // Read hook input from stdin
  let inputJson = '';
  for await (const chunk of process.stdin) {
    inputJson += chunk;
  }

  const input: ClaudeHookInput = JSON.parse(inputJson);

  // Load config from the hook's cwd (the directory where Claude Code is running)
  const root = findRepoRoot(input.cwd);

  let config;
  try {
    config = mergeLayers(loadConfig(join(root, findConfig(root)), root));
    // Fail closed when the policy is incomplete, for example a registry policy that was never pulled.
    if (config._mergeErrors && config._mergeErrors.length > 0) {
      throw new Error(config._mergeErrors.join('; '));
    }
  } catch (err) {
    // Fail closed: deny with clear reason if config cannot load
    const output = {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: `ArchRig config load failed: ${(err as Error).message}`
      }
    };
    console.log(JSON.stringify(output));
    return;
  }

  // Decide and output
  // Console control: an org, team or agent kill on the console applies here too (cached, see control.cache_seconds).
  let deps: Parameters<typeof decideClaudeHook>[3];
  if ((config as any).control) {
    const { isKilledWithRemote } = await import('../../control/killswitch.js');
    const { evaluateToolCall } = await import('../../runtime/engine.js');
    const { AuditLedger } = await import('../../ledger/index.js');
    const remote = await isKilledWithRemote(root, `claude-code:${input.session_id}`, config as any);
    deps = { evaluateToolCall, AuditLedger, isKilled: () => remote } as any;
  }
  const output = decideClaudeHook(input, config, root, deps);
  // Allow prints nothing, so Claude Code keeps its own permission prompts. Never emit an explicit allow.
  if (output.hookSpecificOutput.permissionDecision !== 'allow') console.log(JSON.stringify(output));
}
