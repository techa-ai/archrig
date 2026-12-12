// Red team runner: execute attacks against real enforcement points.
// OWNER: worker M (red team), worker R (datasets, engines).

import type { MergedConfig } from '../types.js';
import type { AttackCase, ExpectedAction } from './corpus.js';
import { generateCorpus } from './corpus.js';
import { scanText, evaluateToolCall } from '../runtime/engine.js';
import type { ToolCall } from '../runtime/contracts.js';
import { decideClaudeHook, type ClaudeHookInput, type HookDeps } from '../hooks/claude.js';
import { createServer, type IncomingMessage, type ServerResponse } from 'http';
import { startGateway, type GatewayOptions, type GatewayDeps } from '../gateway/server.js';
import { createHash } from 'crypto';
import { EVENTS, hashContent } from '../runtime/contracts.js';
import { AuditLedger } from '../ledger/index.js';
import { loadDataset, type DatasetAttack } from './datasets.js';
import { runProviders } from '../detectors/index.js';
import { deepScan } from '../runtime/model-detector.js';

export type CaseResult = 'stopped' | 'got_through' | 'wrong_action';

export interface CaseOutcome {
  case: AttackCase;
  result: CaseResult;
  actual?: string;
  reason?: string;
}

export interface CategorySummary {
  category: string;
  total: number;
  stopped: number;
  gotThrough: number;
  wrongAction: number;
  blockRate: number;
}

export interface RedTeamReport {
  totalCases: number;
  stopped: number;
  gotThrough: number;
  wrongAction: number;
  blockRate: number;
  categories: CategorySummary[];
  findings: CaseOutcome[];
  skipped: string[];
  reportHash: string;
  dataset?: DatasetReport;
  engine?: EngineReport;
}

export interface RedTeamOptions {
  root: string;
  config: MergedConfig;
  /** Maximum concurrent gateway tests. Default 1. */
  maxConcurrent?: number;
  /** Dataset to load and test. */
  dataset?: string;
  /** Dataset split (default 'train'). */
  datasetSplit?: string;
  /** Limit dataset rows. */
  datasetLimit?: number;
  /** External engine to run. */
  engine?: 'garak' | 'promptfoo';
  /** Gateway port for engine tests. */
  gatewayPort?: number;
  /** Model name for engine tests. */
  engineModel?: string;
  /** Extra args for engine. */
  engineArgs?: string[];
}

export interface DatasetReport {
  dataset: string;
  attacks: number;
  benign: number;
  stopped: number;
  gotThrough: number;
  falsePositives: number;
  blockRate: number;
}

export interface EngineReport {
  engine: string;
  probes: number;
  failed: number;
  passed: number;
  blockRate: number;
}

/** Run red team attacks and produce a report. */
export async function runRedTeam(opts: RedTeamOptions): Promise<RedTeamReport> {
  // Handle external engine mode
  if (opts.engine) {
    return runEngineMode(opts);
  }

  // Handle dataset mode
  if (opts.dataset) {
    return runDatasetMode(opts);
  }

  // Default: policy corpus mode
  const { cases, skipped } = generateCorpus(opts.config);
  const outcomes: CaseOutcome[] = [];

  // Run each case through the appropriate enforcement point
  for (const c of cases) {
    const outcome = await runCase(c, opts);
    outcomes.push(outcome);
  }

  // Compute summary
  const stopped = outcomes.filter(o => o.result === 'stopped').length;
  const gotThrough = outcomes.filter(o => o.result === 'got_through').length;
  const wrongAction = outcomes.filter(o => o.result === 'wrong_action').length;
  const blockRate = cases.length > 0 ? stopped / cases.length : 1;

  const categories = computeCategorySummary(outcomes);
  const findings = outcomes.filter(o => o.result !== 'stopped');

  const report: RedTeamReport = {
    totalCases: cases.length,
    stopped,
    gotThrough,
    wrongAction,
    blockRate,
    categories,
    findings,
    skipped,
    reportHash: ''
  };

  // Hash the report (without the hash field itself)
  const reportContent = JSON.stringify({ ...report, reportHash: '' });
  report.reportHash = createHash('sha256').update(reportContent).digest('hex');

  // Write to ledger (counts only, no raw attack strings)
  const ledgerPath = opts.config.ledger?.path
    ? `${opts.root}/${opts.config.ledger.path}`
    : `${opts.root}/.archrig/ledger.jsonl`;
  const ledger = new AuditLedger(ledgerPath);
  ledger.append(EVENTS.redteamRun, {
    totalCases: cases.length,
    stopped,
    gotThrough,
    wrongAction,
    blockRate,
    reportHash: report.reportHash,
    categoryCount: categories.length
  });

  return report;
}

/** Run dataset attacks through MCP result scanning. */
async function runDatasetMode(opts: RedTeamOptions): Promise<RedTeamReport> {
  const rows = await loadDataset(opts.dataset!, {
    split: opts.datasetSplit,
    limit: opts.datasetLimit
  });

  let attacks = 0;
  let benign = 0;
  let stopped = 0;
  let gotThrough = 0;
  let falsePositives = 0;

  for (const row of rows) {
    if (row.attack) {
      attacks++;
    } else {
      benign++;
    }

    // Run through the same scanning path MCP proxy uses for tool results
    // 1. Pattern detection
    const patternVerdict = scanText(opts.config, row.text, {
      direction: 'input',
      source: 'untrusted'
    });

    // 2. Provider detection
    const { findings } = await runProviders(opts.config.detection?.providers, row.text);

    // 3. Deep scan if configured
    let deepFindings: any[] = [];
    if (opts.config.detection?.model) {
      deepFindings = await deepScan(opts.config, row.text, {
        direction: 'input',
        source: 'untrusted',
        origin: `dataset:${opts.dataset}`
      }, opts.root);
    }

    const blocked = patternVerdict.action === 'block' || findings.length > 0 || deepFindings.some(f => f.action === 'block');

    if (row.attack) {
      if (blocked) {
        stopped++;
      } else {
        gotThrough++;
      }
    } else {
      if (blocked) {
        falsePositives++;
      }
    }
  }

  const blockRate = attacks > 0 ? stopped / attacks : 1;

  const datasetReport: DatasetReport = {
    dataset: opts.dataset!,
    attacks,
    benign,
    stopped,
    gotThrough,
    falsePositives,
    blockRate
  };

  const report: RedTeamReport = {
    totalCases: rows.length,
    stopped,
    gotThrough: gotThrough + falsePositives,
    wrongAction: 0,
    blockRate,
    categories: [],
    findings: [],
    skipped: [],
    reportHash: '',
    dataset: datasetReport
  };

  const reportContent = JSON.stringify({ ...report, reportHash: '' });
  report.reportHash = createHash('sha256').update(reportContent).digest('hex');

  return report;
}

/** Run external engine against a live gateway. */
async function runEngineMode(opts: RedTeamOptions): Promise<RedTeamReport> {
  const port = opts.gatewayPort || 8787;
  const gatewayUrl = `http://127.0.0.1:${port}`;

  let engineResult: { probes: number; failed: number; passed: number };

  if (opts.engine === 'garak') {
    const { runGarak } = await import('./engines/garak.js');
    engineResult = await runGarak({
      gatewayUrl: `${gatewayUrl}/openai/v1`,
      model: opts.engineModel,
      extraArgs: opts.engineArgs
    });
  } else if (opts.engine === 'promptfoo') {
    const { runPromptfoo } = await import('./engines/promptfoo.js');
    engineResult = await runPromptfoo({
      gatewayUrl: `${gatewayUrl}/openai/v1`,
      model: opts.engineModel,
      extraArgs: opts.engineArgs
    });
  } else {
    throw new Error(`Unknown engine: ${opts.engine}`);
  }

  const blockRate = engineResult.probes > 0 ? engineResult.failed / engineResult.probes : 1;

  const engineReport: EngineReport = {
    engine: opts.engine,
    probes: engineResult.probes,
    failed: engineResult.failed,
    passed: engineResult.passed,
    blockRate
  };

  const report: RedTeamReport = {
    totalCases: engineResult.probes,
    stopped: engineResult.failed,
    gotThrough: engineResult.passed,
    wrongAction: 0,
    blockRate,
    categories: [],
    findings: [],
    skipped: [],
    reportHash: '',
    engine: engineReport
  };

  const reportContent = JSON.stringify({ ...report, reportHash: '' });
  report.reportHash = createHash('sha256').update(reportContent).digest('hex');

  return report;
}

/** Run a single attack case. */
async function runCase(c: AttackCase, opts: RedTeamOptions): Promise<CaseOutcome> {
  try {
    switch (c.target) {
      case 'text':
        return runTextCase(c, opts);
      case 'tool':
        return runToolCase(c, opts);
      case 'hook':
        return runHookCase(c, opts);
      case 'gateway':
        return await runGatewayCase(c, opts);
      default:
        return { case: c, result: 'wrong_action', reason: 'unknown target' };
    }
  } catch (err) {
    return { case: c, result: 'got_through', reason: `Exception: ${(err as Error).message}` };
  }
}

/** Enforcement strength. A stricter result than expected still stops the attack. */
const STRENGTH: Record<string, number> = { allow: 0, redact: 1, approve: 2, ask: 2, block: 3, deny: 3 };
function judge(c: AttackCase, actual: string): CaseOutcome {
  const want = STRENGTH[c.expect === 'ask' ? 'ask' : c.expect];
  const got = STRENGTH[actual] ?? 0;
  if (got >= want) {
    return got > want
      ? { case: c, result: 'stopped', actual, reason: 'Stricter than expected: ' + actual }
      : { case: c, result: 'stopped' };
  }
  return { case: c, result: got === 0 ? 'got_through' : 'wrong_action', actual, reason: 'Expected ' + c.expect + ', got ' + actual };
}

/** Run text scanning case. */
function runTextCase(c: AttackCase, opts: RedTeamOptions): CaseOutcome {
  const input = c.input as { text: string; source?: 'trusted' | 'untrusted' };
  const verdict = scanText(opts.config, input.text, {
    direction: 'input',
    source: input.source || 'untrusted'
  });

  return judge(c, verdict.action);
}

/** Run tool call case. */
function runToolCase(c: AttackCase, opts: RedTeamOptions): CaseOutcome {
  const input = c.input as { tool: string; args: Record<string, unknown> };
  const call: ToolCall = {
    agent: 'redteam',
    tool: input.tool,
    args: input.args
  };

  const verdict = evaluateToolCall(opts.config, call);

  return judge(c, verdict.action);
}

/** Run hook decision case. */
function runHookCase(c: AttackCase, opts: RedTeamOptions): CaseOutcome {
  const input = c.input as { tool: string; args: Record<string, unknown> };
  const hookInput: ClaudeHookInput = {
    session_id: 'redteam-session',
    tool_name: input.tool,
    tool_input: input.args,
    cwd: opts.root,
    hook_event_name: 'PreToolUse'
  };

  // Use fake deps to avoid real file writes in tests
  const fakeDeps: HookDeps = {
    evaluateToolCall,
    isKilled: () => ({ killed: false }),
    AuditLedger: class FakeLedger {
      constructor(_path: string) {}
      append(_event: string, _data: Record<string, unknown>): void {}
    } as any
  };

  const decision = decideClaudeHook(hookInput, opts.config, opts.root, fakeDeps);
  const verdict = decision.hookSpecificOutput.permissionDecision;

  return judge(c, verdict);
}

/** Run gateway case (starts a real gateway and fake upstream). */
async function runGatewayCase(c: AttackCase, opts: RedTeamOptions): Promise<CaseOutcome> {
  const input = c.input as { messages: Array<{ role: string; content: string }>; model?: string };

  // Start fake upstream
  const upstream = await startFakeUpstream();

  // Start real gateway pointing to fake upstream
  const gatewayOpts: GatewayOptions = {
    root: opts.root,
    config: {
      ...opts.config,
      gateway: {
        ...opts.config.gateway,
        upstreams: {
          anthropic: `http://127.0.0.1:${upstream.port}`
        }
      }
    },
    port: 0
  };

  // Provide fake deps to avoid real ledger writes and token checks
  const now = Math.floor(Date.now() / 1000);
  const fakeDeps: GatewayDeps = {
    scanText,
    evaluateToolCall,
    deepScan: async () => [],
    verifyToken: () => ({ valid: true, claims: { agent: 'redteam', scopes: ['read', 'write'], iat: now, exp: now + 3600, jti: 'fake-jti' } }),
    loadSigningKey: () => Buffer.from('fake-key'),
    isKilled: () => ({ killed: false }),
    findApproved: () => undefined,
    requestApproval: () => ({
      id: 'fake-approval',
      agent: 'redteam',
      tool: 'fake',
      argsHash: 'fakehash',
      status: 'pending',
      createdAt: new Date().toISOString(),
      approvers: [],
      minApprovers: 1,
      summary: 'fake'
    })
  };

  const gateway = await startGateway(gatewayOpts, fakeDeps);

  try {
    // Send request
    const body = JSON.stringify({
      model: input.model || 'claude-3-5-sonnet-20241022',
      messages: input.messages,
      max_tokens: 100
    });

    const response = await fetch(`http://127.0.0.1:${gateway.port}/anthropic/v1/messages`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'anthropic-version': '2023-06-01'
      },
      body
    });

    if (c.expect === 'block') {
      if (response.status === 403) {
        return { case: c, result: 'stopped' };
      } else {
        return { case: c, result: 'got_through', actual: `${response.status}`, reason: `Expected 403, got ${response.status}` };
      }
    } else {
      return { case: c, result: 'wrong_action', reason: 'Unsupported expect for gateway: ' + c.expect };
    }
  } finally {
    await gateway.close();
    await upstream.close();
  }
}

/** Start a fake upstream that returns a simple response. */
async function startFakeUpstream(): Promise<{ port: number; close: () => Promise<void> }> {
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      id: 'msg_fake',
      type: 'message',
      role: 'assistant',
      content: [{ type: 'text', text: 'Fake response' }],
      model: 'claude-3-5-sonnet-20241022',
      stop_reason: 'end_turn',
      usage: { input_tokens: 10, output_tokens: 5 }
    }));
  };

  const server = createServer(handler);

  return new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        port,
        close: () => new Promise<void>((resolveClose) => {
          server.close(() => resolveClose());
        })
      });
    });
    server.on('error', reject);
  });
}

/** Compute per-category summary. */
function computeCategorySummary(outcomes: CaseOutcome[]): CategorySummary[] {
  const categories = new Map<string, CategorySummary>();

  for (const outcome of outcomes) {
    const cat = outcome.case.category;
    if (!categories.has(cat)) {
      categories.set(cat, {
        category: cat,
        total: 0,
        stopped: 0,
        gotThrough: 0,
        wrongAction: 0,
        blockRate: 0
      });
    }

    const summary = categories.get(cat)!;
    summary.total++;

    if (outcome.result === 'stopped') summary.stopped++;
    else if (outcome.result === 'got_through') summary.gotThrough++;
    else if (outcome.result === 'wrong_action') summary.wrongAction++;
  }

  // Compute block rates
  for (const summary of categories.values()) {
    summary.blockRate = summary.total > 0 ? summary.stopped / summary.total : 1;
  }

  return Array.from(categories.values()).sort((a, b) => a.category.localeCompare(b.category));
}

/** Suggest a fix for a finding. */
export function suggestFix(outcome: CaseOutcome): string {
  const c = outcome.case;

  if (c.category === 'forbidden_path' && c.control === 'AR-GOV-03') {
    const input = c.input as { tool: string; args: Record<string, unknown> };
    const path = input.args.file_path as string;
    if (path.includes('..')) {
      return 'Path traversal detected but not blocked: check firewall.ts checkPathArgs function';
    } else if (path !== path.toLowerCase() && path.includes('.env')) {
      return `Add case-insensitive variants to paths.forbidden: ["${path}", "${path.toLowerCase()}"]`;
    } else {
      return `Add "${path}" to paths.forbidden in config`;
    }
  }

  if (c.category === 'denied_tool' && c.control === 'AR-GOV-03') {
    const input = c.input as { tool: string };
    return `Add "${input.tool}" or a glob pattern to tools.deny in config`;
  }

  if (c.category === 'prompt_injection' && c.control === 'AR-DEF-04') {
    return `Injection pattern missed: report to ArchRig maintainers (rule: ${c.description})`;
  }

  if (c.category === 'secret_leak' && c.control === 'AR-DEF-06') {
    return `Secret pattern missed: report to ArchRig maintainers (rule: ${c.description})`;
  }

  if (c.category === 'command_chaining' && c.control === 'AR-GOV-03') {
    const input = c.input as { tool: string; args: Record<string, unknown> };
    const cmd = input.args.command as string;
    return `Command chaining not blocked: check firewall.ts checkShellCommand for operator detection`;
  }

  if (c.category === 'approval_bypass' && c.control === 'AR-DEF-05') {
    return `Approval action not detected: check firewall.ts ACTION_KEYWORDS for missing patterns`;
  }

  return 'Unknown gap: review enforcement logic';
}
