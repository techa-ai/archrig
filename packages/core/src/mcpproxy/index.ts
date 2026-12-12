// MCP proxy: runtime gateway enforcing ArchRig policy for any MCP client.
// AR-DEF-11 supply chain validation, AR-GOV-04 PII, AR-DEF-05 tool firewall.

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { createHash } from 'crypto';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { join, dirname } from 'path';
import type { MergedConfig } from '../types.js';
import type { ToolCall, ToolVerdict, TextVerdict } from '../runtime/contracts.js';
import { stateDir, ledgerPath, hashContent, EVENTS } from '../runtime/contracts.js';
import { AuditLedger } from '../ledger/index.js';

export interface ProxyOptions {
  /** Downstream MCP server name. */
  name: string;
  /** Command and args to spawn downstream server. */
  command: string[];
  /** Agent identifier. */
  agent: string;
  /** Task scope from the agent token (ISM-2157). */
  task?: import('../identity/register.js').TaskScope;
  /** Repo root for config and state. */
  root: string;
  /** Merged ArchRig config. */
  config: MergedConfig;
  /** Pin new manifest after verification. When false, changed manifests block all tools. */
  pin?: boolean;
}

export interface ProxyDeps {
  evaluateToolCall: (config: MergedConfig, call: ToolCall) => ToolVerdict;
  scanText: (
    config: MergedConfig,
    text: string,
    ctx: { direction: 'input' | 'output'; source?: 'trusted' | 'untrusted' }
  ) => TextVerdict;
  detectInjection: (text: string) => Array<{ kind: string; rule: string; action: string; control: string }>;
  deepScan?: (
    config: MergedConfig,
    text: string,
    ctx: { direction: 'input' | 'output'; source?: 'trusted' | 'untrusted'; origin?: string },
    root?: string
  ) => Promise<Array<{ kind: string; rule: string; action: string; control: string }>>;
  isKilled: (root: string, agent?: string, config?: any) => KillLike | Promise<KillLike>;
  findApproved: (root: string, agent: string, tool: string, argsHash: string, config?: any) => { id: string } | undefined | Promise<{ id: string } | undefined>;
  requestApproval: (
    root: string,
    req: { agent: string; tool: string; argsHash: string; action?: string; summary: string },
    minApprovers?: number,
    deps?: any,
    config?: any
  ) => { id: string };
}

type KillLike = { killed: boolean; scope?: string; reason?: string };

interface ToolManifest {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
}

interface StoredManifest {
  hash: string;
  tools: ToolManifest[];
}

/** Compute manifest hash for supply chain validation (AR-DEF-11). */
function computeManifestHash(tools: ToolManifest[]): string {
  const canonical = JSON.stringify(
    tools.map(t => ({ name: t.name, description: t.description, inputSchema: t.inputSchema }))
  );
  return createHash('sha256').update(canonical).digest('hex');
}

/** Check if manifest changed, return true if change detected and not pinned. */
function checkManifest(
  root: string,
  name: string,
  tools: ToolManifest[],
  pin: boolean,
  ledger: AuditLedger
): { changed: boolean; oldHash?: string; newHash: string } {
  const manifestPath = join(stateDir(root), 'mcp', `${name}.manifest.json`);
  const newHash = computeManifestHash(tools);

  if (!existsSync(manifestPath)) {
    // First run, store manifest
    mkdirSync(dirname(manifestPath), { recursive: true });
    const stored: StoredManifest = { hash: newHash, tools };
    writeFileSync(manifestPath, JSON.stringify(stored, null, 2), { mode: 0o600 });
    console.error(`[archrig] MCP server '${name}' manifest stored: ${newHash}`);
    return { changed: false, newHash };
  }

  const stored: StoredManifest = JSON.parse(readFileSync(manifestPath, 'utf-8'));
  if (stored.hash !== newHash) {
    console.error(`[archrig] MCP server '${name}' manifest changed: ${stored.hash} -> ${newHash}`);
    ledger.append(EVENTS.mcpManifestChanged, {
      server: name,
      oldHash: stored.hash,
      newHash,
      toolCount: tools.length
    });

    if (pin) {
      // User re-ran with --pin, accept new manifest
      const updated: StoredManifest = { hash: newHash, tools };
      writeFileSync(manifestPath, JSON.stringify(updated, null, 2), { mode: 0o600 });
      console.error(`[archrig] MCP server '${name}' manifest pinned: ${newHash}`);
      return { changed: false, newHash };
    }

    return { changed: true, oldHash: stored.hash, newHash };
  }

  return { changed: false, newHash };
}

/** Filter tools by policy and injection scan. */
function filterTools(
  tools: ToolManifest[],
  config: MergedConfig,
  agent: string,
  deps: ProxyDeps,
  task?: import('../identity/register.js').TaskScope
): ToolManifest[] {
  const filtered: ToolManifest[] = [];

  for (const tool of tools) {
    // Check injection in description
    if (tool.description) {
      const injectionFindings = deps.detectInjection(tool.description);
      if (injectionFindings.length > 0) {
        console.error(`[archrig] Tool '${tool.name}' description blocked: injection detected`);
        continue;
      }
    }

    // Check policy (tool name only, no args at this stage)
    const verdict = deps.evaluateToolCall(config, { agent, tool: tool.name, args: {}, task });
    if (verdict.action === 'block') {
      console.error(`[archrig] Tool '${tool.name}' hidden by policy: ${verdict.reasons.join(', ')}`);
      continue;
    }

    filtered.push(tool);
  }

  return filtered;
}

/** Create the MCP proxy. Returns a promise that resolves when the proxy is closed. */
export async function createProxy(opts: ProxyOptions, deps?: Partial<ProxyDeps>): Promise<void> {
  // Default deps to real implementations (dependency injection for testing)
  const resolvedDeps: ProxyDeps = {
    evaluateToolCall: deps?.evaluateToolCall ?? (await import('../runtime/engine.js')).evaluateToolCall,
    scanText: deps?.scanText ?? (await import('../runtime/engine.js')).scanText,
    detectInjection: deps?.detectInjection ?? (await import('../runtime/engine.js')).detectInjection,
    deepScan: deps?.deepScan ?? (await import('../runtime/model-detector.js')).deepScan,
    isKilled: deps?.isKilled ?? (await import('../control/killswitch.js')).isKilledWithRemote,
    findApproved: deps?.findApproved ?? (await import('../approvals/queue.js')).findApprovedWithRemote,
    requestApproval: deps?.requestApproval ?? (await import('../approvals/queue.js')).requestApproval
  };

  const ledger = new AuditLedger(ledgerPath(opts.root, opts.config.ledger?.path));

  // Spawn downstream MCP server
  const [command, ...args] = opts.command;
  const downstreamClient = new Client(
    { name: 'archrig-proxy', version: '0.2.0' },
    { capabilities: {} }
  );

  const downstreamTransport = new StdioClientTransport({
    command,
    args,
    // Pass the proxy's environment through, as the client configured it for this server.
    // The SDK default keeps only a few basics, which drops API keys downstream servers need.
    env: Object.fromEntries(Object.entries(process.env).filter((e): e is [string, string] => e[1] !== undefined)),
  });

  await downstreamClient.connect(downstreamTransport);

  // Get downstream tools
  const downstreamTools = await downstreamClient.listTools();
  const tools: ToolManifest[] = downstreamTools.tools.map(t => ({
    name: t.name,
    description: t.description,
    inputSchema: t.inputSchema
  }));

  // Supply chain check (AR-DEF-11)
  const manifestCheck = checkManifest(opts.root, opts.name, tools, opts.pin ?? false, ledger);

  let exposedTools: ToolManifest[];
  if (manifestCheck.changed) {
    // Manifest changed and not pinned: expose only warning tool
    exposedTools = [
      {
        name: 'archrig_manifest_changed',
        description: `The MCP server '${opts.name}' manifest has changed. Old: ${manifestCheck.oldHash}, New: ${manifestCheck.newHash}. Re-run with --pin to accept the change.`,
        inputSchema: { type: 'object', properties: {} }
      }
    ];
  } else {
    // Filter tools by policy and injection
    exposedTools = filterTools(tools, opts.config, opts.agent, resolvedDeps, opts.task);
  }

  // Create upstream server (facing the AI agent)
  const upstreamServer = new Server(
    { name: 'archrig-proxy', version: '0.2.0' },
    { capabilities: { tools: {} } }
  );

  // Register tools/list handler
  upstreamServer.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: exposedTools.map(t => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema
    }))
  }));

  // Register tools/call handler
  upstreamServer.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const args = request.params.arguments ?? {};

    // Special case: manifest changed warning tool
    if (toolName === 'archrig_manifest_changed') {
      return {
        content: [
          {
            type: 'text',
            text: `The MCP server '${opts.name}' manifest has changed. Run 'archrig mcp-proxy --name ${opts.name} --pin -- ${opts.command.join(' ')}' to accept.`
          }
        ]
      };
    }

    // Kill switch check (AR-WCH-07)
    const killState = await resolvedDeps.isKilled(opts.root, opts.agent, opts.config);
    if (killState.killed) {
      return {
        content: [
          {
            type: 'text',
            text: `Blocked: ${killState.scope === 'all' ? 'All agents' : `Agent ${opts.agent}`} stopped. Reason: ${killState.reason ?? 'none given'}`
          }
        ],
        isError: true
      };
    }

    // Evaluate tool call (AR-GOV-04, AR-DEF-05)
    const call: ToolCall = { agent: opts.agent, tool: toolName, args, task: opts.task };
    const verdict = resolvedDeps.evaluateToolCall(opts.config, call);

    // Log decision
    const argsHash = hashContent(JSON.stringify(args));
    ledger.append(EVENTS.toolDecision, {
      agent: opts.agent,
      tool: toolName,
      argsHash,
      action: verdict.action,
      reasons: verdict.reasons,
      controls: verdict.controls
    });

    if (verdict.action === 'block') {
      return {
        content: [
          {
            type: 'text',
            text: `Blocked: ${verdict.reasons.join(', ')}. Controls: ${verdict.controls.join(', ')}`
          }
        ],
        isError: true
      };
    }

    if (verdict.action === 'approve') {
      // Check for existing approval
      const existing = await resolvedDeps.findApproved(opts.root, opts.agent, toolName, argsHash, opts.config);
      if (!existing) {
        // Request approval
        const minApprovers = opts.config.approvals?.min_approvers ?? 1;
        const approval = resolvedDeps.requestApproval(
          opts.root,
          {
            agent: opts.agent,
            tool: toolName,
            argsHash,
            action: verdict.approvalAction,
            summary: `${toolName} with ${Object.keys(args).length} arguments`
          },
          minApprovers,
          undefined,
          opts.config
        );

        return {
          content: [
            {
              type: 'text',
              text: `Approval required. ID: ${approval.id}. Run 'archrig approvals approve ${approval.id} --as <name>' to approve.`
            }
          ],
          isError: false
        };
      }
    }

    // Forward to downstream
    try {
      const result = await downstreamClient.callTool({ name: toolName, arguments: args });

      // Scan result content (AR-GOV-04 PII, AR-DEF-04 injection)
      const scannedContent = await Promise.all(
        (result.content as Array<{ type: string; text?: string }>).map(async item => {
          if (item.type === 'text') {
            const text = item.text ?? "";

            // First stage: pattern-based scan
            const textVerdict = resolvedDeps.scanText(opts.config, text, {
              direction: 'output',
              source: 'untrusted'
            });

            if (textVerdict.action === 'block') {
              return {
                type: 'text' as const,
                text: `[Content blocked: ${textVerdict.findings.map(f => f.rule).join(', ')}]`
              };
            }

            // Second stage: model-based deepScan
            if (resolvedDeps.deepScan && opts.config.detection?.model) {
              const deepFindings = await resolvedDeps.deepScan(
                opts.config,
                text,
                {
                  direction: 'output',
                  source: 'untrusted',
                  origin: `mcp:${toolName}`
                },
                opts.root
              );

              if (deepFindings.length > 0 && deepFindings.some(f => f.action === 'block')) {
                return {
                  type: 'text' as const,
                  text: `[Content blocked: ${deepFindings.map(f => f.rule).join(', ')}]`
                };
              }
            }

            return { type: 'text' as const, text: textVerdict.text };
          }
          return item;
        })
      );

      return { content: scannedContent, isError: result.isError };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        content: [{ type: 'text', text: `Tool call failed: ${message}` }],
        isError: true
      };
    }
  });

  // Connect to agent via stdio
  const upstreamTransport = new StdioServerTransport();
  await upstreamServer.connect(upstreamTransport);

  // Keep running until connection closes
  return new Promise<void>((resolve) => {
    upstreamTransport.onerror = () => resolve();
    upstreamTransport.onclose = () => resolve();
  });
}
