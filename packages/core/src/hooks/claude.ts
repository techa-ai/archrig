// Claude Code PreToolUse hook enforcement (AR-GAT-02, AR-GAT-05)
import { MergedConfig } from '../types.js';
import { ToolCall, ToolVerdict, EVENTS, hashContent } from '../runtime/contracts.js';
import { evaluateToolCall } from '../runtime/engine.js';
import { isKilled } from '../control/killswitch.js';
import { AuditLedger } from '../ledger/index.js';
import { resolveCaller } from '../identity/resolve.js';

export interface ClaudeHookInput {
  session_id: string;
  tool_name: string;
  tool_input: Record<string, unknown>;
  cwd: string;
  hook_event_name: string;
}

export interface ClaudeHookOutput {
  hookSpecificOutput: {
    hookEventName: 'PreToolUse';
    permissionDecision: 'allow' | 'ask' | 'deny';
    permissionDecisionReason?: string;
  };
}

export type HookDeps = {
  evaluateToolCall: typeof evaluateToolCall;
  isKilled: typeof isKilled;
  AuditLedger: typeof AuditLedger;
};

/** Map Claude Code tool names to canonical tool names for policy evaluation. */
function mapToolName(toolName: string, toolInput: Record<string, unknown>): { tool: string; args: Record<string, unknown> } {
  // MCP tools: mcp__<server>__<tool> stays as is
  if (toolName.startsWith('mcp__')) {
    return { tool: toolName, args: toolInput };
  }

  // Bash: extract command for evaluation
  if (toolName === 'Bash') {
    return { tool: 'bash', args: { command: toolInput.command } };
  }

  // File operations: extract path
  if (toolName === 'Read' || toolName === 'Edit' || toolName === 'Write') {
    return { tool: toolName.toLowerCase(), args: { path: toolInput.file_path } };
  }

  if (toolName === 'MultiEdit') {
    // MultiEdit has edits array
    return { tool: 'multiedit', args: toolInput };
  }

  if (toolName === 'NotebookEdit') {
    return { tool: 'notebookedit', args: { path: toolInput.notebook_path } };
  }

  if (toolName === 'Glob' || toolName === 'Grep') {
    return { tool: toolName.toLowerCase(), args: { path: toolInput.path } };
  }

  // Default: pass through
  return { tool: toolName, args: toolInput };
}

/** Core hook decision logic (pure function for testing). */
export function decideClaudeHook(
  input: ClaudeHookInput,
  config: MergedConfig,
  root: string,
  deps: HookDeps = {
    evaluateToolCall,
    isKilled,
    AuditLedger
  }
): ClaudeHookOutput {
  // ARCHRIG_AGENT_TOKEN, when set, names the agent and its task scope (ISM-2133, ISM-2157).
  const caller = resolveCaller(root, `claude-code:${input.session_id}`);
  const agent = caller.agent;
  if (caller.error) {
    new deps.AuditLedger(config.ledger?.path ? `${root}/${config.ledger.path}` : `${root}/.archrig/ledger.jsonl`)
      .append(EVENTS.tokenRejected, { agent, tool: input.tool_name, reason: caller.error });
    return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: `ArchRig ${caller.error}` } };
  }

  // 1. Check kill switch (AR-WCH-07)
  const killState = deps.isKilled(root, agent);
  if (killState.killed) {
    const killLedger = new deps.AuditLedger(config.ledger?.path ? `${root}/${config.ledger.path}` : `${root}/.archrig/ledger.jsonl`);
    killLedger.append(EVENTS.hookDecision, {
      agent,
      tool: input.tool_name,
      decision: 'deny',
      controls: ['AR-WCH-07'],
      reason: 'kill switch',
      inputHash: hashContent(JSON.stringify(input.tool_input))
    });
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: `Kill switch active: ${killState.reason || 'all agents stopped'}`
      }
    };
  }

  // 2. Map tool name and evaluate against policy
  const { tool, args } = mapToolName(input.tool_name, input.tool_input);
  const call: ToolCall = { agent, tool, args, task: caller.task };

  const verdict: ToolVerdict = deps.evaluateToolCall(config, call);

  // 3. Convert verdict to Claude Code hook response
  let decision: 'allow' | 'ask' | 'deny';
  let reason: string | undefined;

  if (verdict.action === 'block') {
    decision = 'deny';
    reason = verdict.reasons.join('; ');
  } else if (verdict.action === 'approve') {
    // Need human approval (AR-DEF-05)
    decision = 'ask';
    reason = verdict.reasons.join('; ') || `Requires approval: ${verdict.approvalAction || 'high-risk action'}`;
  } else {
    decision = 'allow';
  }

  // Report-only rollout: record what would have happened, let the call run (kill switch still applies).
  const wouldBe = decision;
  if (config.enforcement === 'report' && decision !== 'allow') { decision = 'allow'; reason = undefined; }

  // 4. Ledger the decision (metadata only, no raw input)
  const ledgerPath = config.ledger?.path
    ? `${root}/${config.ledger.path}`
    : `${root}/.archrig/ledger.jsonl`;
  const ledger = new deps.AuditLedger(ledgerPath);
  ledger.append(EVENTS.hookDecision, {
    agent,
    tool: input.tool_name,
    decision,
    ...(wouldBe !== decision ? { reportOnly: true, wouldBe } : {}),
    controls: verdict.controls,
    inputHash: hashContent(JSON.stringify(input.tool_input))
  });

  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: decision,
      permissionDecisionReason: reason
    }
  };
}
