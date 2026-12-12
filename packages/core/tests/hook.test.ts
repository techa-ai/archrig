import { describe, it, expect } from 'vitest';
import { decideClaudeHook, ClaudeHookInput } from '../src/hooks/claude';
import { MergedConfig } from '../src/types';
import { ToolCall, ToolVerdict } from '../src/runtime/contracts';

// Fake dependencies for testing
const fakeEvaluateToolCall = (config: MergedConfig, call: ToolCall): ToolVerdict => {
  // Deny bash commands
  if (call.tool === 'bash' && typeof call.args.command === 'string' && call.args.command.includes('rm -rf')) {
    return { action: 'block', reasons: ['Dangerous command'], controls: ['AR-GOV-03'] };
  }

  // Approve payment tools
  if (call.tool.includes('payment')) {
    return { action: 'approve', reasons: ['Payment requires approval'], controls: ['AR-DEF-05'], approvalAction: 'payment' };
  }

  // Allow everything else
  return { action: 'allow', reasons: [], controls: [] };
};

const fakeIsKilled = (root: string, agent?: string) => {
  if (root.includes('killed')) return { killed: true, reason: 'Test kill' };
  return { killed: false };
};

const fakeLedger: any = class {
  constructor() {}
  append() {}
};

const deps = {
  evaluateToolCall: fakeEvaluateToolCall,
  isKilled: fakeIsKilled,
  AuditLedger: fakeLedger
};

const minimalConfig: MergedConfig = {
  org: { name: 'Test Org' },
  _ledgerPath: '/tmp/test.jsonl'
};

describe('Claude Code hook', () => {
  it('allows safe file reads', () => {
    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Read',
      tool_input: { file_path: '/home/user/test.txt' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    const result = decideClaudeHook(input, minimalConfig, '/home/user', deps);
    expect(result.hookSpecificOutput.permissionDecision).toBe('allow');
  });

  it('blocks dangerous bash commands', () => {
    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Bash',
      tool_input: { command: 'rm -rf /' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    const result = decideClaudeHook(input, minimalConfig, '/home/user', deps);
    expect(result.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(result.hookSpecificOutput.permissionDecisionReason).toContain('Dangerous command');
  });

  it('asks for approval on payment actions', () => {
    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'mcp__stripe__create_payment',
      tool_input: { amount: 1000 },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    const result = decideClaudeHook(input, minimalConfig, '/home/user', deps);
    expect(result.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(result.hookSpecificOutput.permissionDecisionReason).toContain('approval');
  });

  it('denies all tools when kill switch is active', () => {
    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Read',
      tool_input: { file_path: '/test.txt' },
      cwd: '/killed',
      hook_event_name: 'PreToolUse'
    };

    const result = decideClaudeHook(input, minimalConfig, '/killed', deps);
    expect(result.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(result.hookSpecificOutput.permissionDecisionReason).toContain('Kill switch');
  });

  it('maps Edit tool to file operation', () => {
    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Edit',
      tool_input: { file_path: '/src/test.ts', old_string: 'a', new_string: 'b' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    const result = decideClaudeHook(input, minimalConfig, '/home/user', deps);
    expect(result.hookSpecificOutput.permissionDecision).toBe('allow');
  });

  it('maps MCP tools correctly', () => {
    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'mcp__filesystem__read_file',
      tool_input: { path: '/data.json' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    const result = decideClaudeHook(input, minimalConfig, '/home/user', deps);
    expect(result.hookSpecificOutput.permissionDecision).toBe('allow');
  });

  it('handles Glob tool', () => {
    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Glob',
      tool_input: { path: '/src', pattern: '*.ts' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    const result = decideClaudeHook(input, minimalConfig, '/home/user', deps);
    expect(result.hookSpecificOutput.permissionDecision).toBe('allow');
  });

  it('handles Grep tool', () => {
    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Grep',
      tool_input: { path: '/src', query: 'TODO' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    const result = decideClaudeHook(input, minimalConfig, '/home/user', deps);
    expect(result.hookSpecificOutput.permissionDecision).toBe('allow');
  });

  it('outputs correct JSON structure', () => {
    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Read',
      tool_input: { file_path: '/test.txt' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    const result = decideClaudeHook(input, minimalConfig, '/home/user', deps);
    expect(result.hookSpecificOutput.hookEventName).toBe('PreToolUse');
    expect(['allow', 'ask', 'deny']).toContain(result.hookSpecificOutput.permissionDecision);
  });

  it('writes ledger entry for each decision', () => {
    let ledgerCalled = false;
    const testLedger: any = class {
      constructor() {}
      append(event: string, data: any) {
        ledgerCalled = true;
        expect(event).toBe('hook_decision');
        expect(data.tool).toBe('Read');
        expect(data.decision).toBeTruthy();
      }
    };

    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Read',
      tool_input: { file_path: '/test.txt' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    decideClaudeHook(input, minimalConfig, '/home/user', {
      ...deps,
      AuditLedger: testLedger
    });

    expect(ledgerCalled).toBe(true);
  });

  it('includes control ids in ledger entry', () => {
    let controls: string[] = [];
    const testLedger: any = class {
      constructor() {}
      append(event: string, data: any) {
        controls = data.controls;
      }
    };

    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Bash',
      tool_input: { command: 'rm -rf /' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    decideClaudeHook(input, minimalConfig, '/home/user', {
      ...deps,
      AuditLedger: testLedger
    });

    expect(controls).toContain('AR-GOV-03');
  });

  it('never logs raw input, only hash', () => {
    let loggedData: any = null;
    const testLedger: any = class {
      constructor() {}
      append(event: string, data: any) {
        loggedData = data;
      }
    };

    const input: ClaudeHookInput = {
      session_id: 'test-session',
      tool_name: 'Read',
      tool_input: { file_path: '/secret/password.txt' },
      cwd: '/home/user',
      hook_event_name: 'PreToolUse'
    };

    decideClaudeHook(input, minimalConfig, '/home/user', {
      ...deps,
      AuditLedger: testLedger
    });

    expect(loggedData.inputHash).toBeTruthy();
    expect(loggedData.inputHash).toHaveLength(64); // sha256 hex
    expect(JSON.stringify(loggedData)).not.toContain('password');
  });
});

describe('cross agent tool names', () => {
  it('a policy allowing read_file allows Claude Code Read and Grep, and denying write_file blocks Edit', async () => {
    const { evaluateToolCall } = await import('../src/runtime/engine.js');
    const cfg: any = { tools: { allow: ['read_file', 'run_command'], deny: ['write_file'] } };
    expect(evaluateToolCall(cfg, { agent: 'a', tool: 'read', args: { path: 'src/a.ts' } }).action).toBe('allow');
    expect(evaluateToolCall(cfg, { agent: 'a', tool: 'grep', args: {} }).action).toBe('allow');
    expect(evaluateToolCall(cfg, { agent: 'a', tool: 'edit', args: { path: 'src/a.ts' } }).action).toBe('block');
    expect(evaluateToolCall(cfg, { agent: 'a', tool: 'web_fetch', args: {} }).action).toBe('block');
  });
});
