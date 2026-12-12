import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { verifyClaim } from '../verify/claims.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ErrorCode
} from '@modelcontextprotocol/sdk/types.js';
import { ArchRigConfig } from '../types.js';
import { loadConfig } from '../policy/loader.js';
import { checkPolicy } from '../policy/checker.js';
import { execSync } from 'child_process';
import { existsSync, readFileSync } from 'fs';
import { isKilled } from '../control/killswitch.js';
import { evaluateToolCall } from '../runtime/engine.js';
import { requestApproval, getApproval } from '../approvals/queue.js';
import { AuditLedger } from '../ledger/index.js';
import { EVENTS, ledgerPath, hashContent } from '../runtime/contracts.js';
import { dirname } from 'path';

export async function startMCPServer(configPath: string): Promise<void> {
  const config = loadConfig(configPath);
  const checkLog: Map<string, { passed: boolean; timestamp: string }> = new Map();
  const root = dirname(configPath);
  const ledger = new AuditLedger(ledgerPath(root, config.ledger?.path));
  const agent = process.env.ARCHRIG_AGENT || 'mcp-client';

  const server = new Server(
    {
      name: 'archrig',
      version: '0.1.0'
    },
    {
      capabilities: {
        tools: {}
      }
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      {
        name: 'policy_get',
        description: 'Get the current ArchRig policy configuration for this repository',
        inputSchema: {
          type: 'object',
          properties: {}
        }
      },
      {
        name: 'policy_check',
        description: 'Check files or a diff against the ArchRig policy (allowed tools, forbidden paths, etc.)',
        inputSchema: {
          type: 'object',
          properties: {
            files: {
              type: 'array',
              items: { type: 'string' },
              description: 'List of file paths to check'
            },
            diff: {
              type: 'string',
              description: 'Git diff content to check'
            }
          }
        }
      },
      {
        name: 'gate_status',
        description: 'Get the status of gate checks for a lifecycle stage (spec, plan, build, test, review, release)',
        inputSchema: {
          type: 'object',
          properties: {
            stage: {
              type: 'string',
              enum: ['spec', 'plan', 'build', 'test', 'review', 'release'],
              description: 'The lifecycle stage'
            }
          },
          required: ['stage']
        }
      },
      {
        name: 'run_checks',
        description: 'Run gate checks for a lifecycle stage and log results for use with verify_claims',
        inputSchema: {
          type: 'object',
          properties: {
            stage: {
              type: 'string',
              enum: ['spec', 'plan', 'build', 'test', 'review', 'release']
            }
          },
          required: ['stage']
        }
      },
      {
        name: 'verify_claims',
        description: 'Verify a list of claims against the repository (file_exists, file_changed, command_passed, symbol_exists, source_quote). Every verified or blocked claim is logged to the audit ledger.',
        inputSchema: {
          type: 'object',
          properties: {
            claims: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  kind: {
                    type: 'string',
                    enum: ['file_exists', 'file_changed', 'command_passed', 'symbol_exists', 'source_quote']
                  },
                  value: { type: 'string' },
                  source: { type: 'string', description: 'For source_quote: the source file path' },
                  quote: { type: 'string', description: 'For source_quote: the quoted text to find' }
                }
              }
            }
          },
          required: ['claims']
        }
      },
      {
        name: 'check_tool_call',
        description: 'Check whether a tool call is allowed, blocked, or needs approval before you execute it. Use this before calling any tool that might be restricted by policy.',
        inputSchema: {
          type: 'object',
          properties: {
            tool: { type: 'string', description: 'Tool name' },
            args: { type: 'object', description: 'Tool arguments' }
          },
          required: ['tool', 'args']
        }
      },
      {
        name: 'request_approval',
        description: 'Request human approval for a high-risk action (payment, delete, send, deploy). The request is queued and returns an approval id. Check status with approval_status.',
        inputSchema: {
          type: 'object',
          properties: {
            tool: { type: 'string', description: 'Tool name' },
            args: { type: 'object', description: 'Tool arguments (hashed, never stored in full)' },
            summary: { type: 'string', description: 'Short human summary without sensitive values' }
          },
          required: ['tool', 'args', 'summary']
        }
      },
      {
        name: 'approval_status',
        description: 'Get the status of an approval request (pending, approved, denied)',
        inputSchema: {
          type: 'object',
          properties: {
            id: { type: 'string', description: 'Approval request id' }
          },
          required: ['id']
        }
      },
      {
        name: 'package_facts',
        description: 'Get the installed version of an npm package from package.json',
        inputSchema: {
          type: 'object',
          properties: {
            package: {
              type: 'string',
              description: 'Package name'
            }
          },
          required: ['package']
        }
      }
    ]
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;

    // Check kill switch first (AR-WCH-07)
    const killState = isKilled(root, agent);
    if (killState.killed) {
      throw new McpError(
        ErrorCode.InternalError,
        `Agent stopped: ${killState.reason || 'kill switch active'}`
      );
    }

    try {
      switch (name) {
        case 'policy_get':
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(config, null, 2)
              }
            ]
          };

        case 'policy_check': {
          const files = (args?.files as string[]) || [];
          const result = checkPolicy(config, files);
          return {
            content: [
              {
                type: 'text',
                text: `Passed: ${result.passed}\nErrors: ${result.errors.join(', ') || 'none'}`
              }
            ]
          };
        }

        case 'gate_status': {
          const stage = args?.stage as string;
          const gate = config.gates?.[stage as keyof typeof config.gates];
          if (!gate?.checks) {
            return {
              content: [{ type: 'text', text: `No checks defined for stage ${stage}` }]
            };
          }

          const status = gate.checks.map(check => {
            const logKey = `${stage}:${check.name}`;
            const log = checkLog.get(logKey);
            return `${check.name}: ${log ? (log.passed ? 'passed' : 'failed') : 'not run'}`;
          });

          return {
            content: [{ type: 'text', text: status.join('\n') }]
          };
        }

        case 'run_checks': {
          const stage = args?.stage as string;
          const gate = config.gates?.[stage as keyof typeof config.gates];
          if (!gate?.checks) {
            return {
              content: [{ type: 'text', text: `No checks for stage ${stage}` }]
            };
          }

          const results: string[] = [];
          for (const check of gate.checks) {
            try {
              execSync(check.command, { stdio: 'pipe' });
              checkLog.set(`${stage}:${check.name}`, { passed: true, timestamp: new Date().toISOString() });
              results.push(`${check.name}: passed`);
            } catch (err) {
              checkLog.set(`${stage}:${check.name}`, { passed: false, timestamp: new Date().toISOString() });
              results.push(`${check.name}: failed`);
            }
          }

          return {
            content: [{ type: 'text', text: results.join('\n') }]
          };
        }

        case 'verify_claims': {
          const claims = (args?.claims as Array<{ kind: string; value: string; source?: string; quote?: string }>) || [];
          const results = claims.map(claim => {
            const r = verifyClaim(claim, checkLog, root, config);

            // Log to ledger (AR-GND-02, AR-GND-04, AR-VRF-01)
            const event = r.verified ? EVENTS.claimVerified : EVENTS.claimBlocked;
            const data: Record<string, unknown> = {
              agent,
              kind: claim.kind,
              verified: r.verified
            };

            if (claim.kind === 'source_quote') {
              data.source = claim.source;
              data.quoteHash = claim.quote ? hashContent(claim.quote) : null;
            } else {
              data.value = claim.value;
            }

            if (r.control) data.control = r.control;
            if (r.reason) data.reason = r.reason;

            ledger.append(event, data);

            return `${claim.kind} ${claim.value || claim.source}: ${r.verified ? 'verified' : 'unverified'}${r.reason ? ` (${r.reason})` : ''}${r.control ? ` [${r.control}]` : ''}`;
          });

          return {
            content: [{ type: 'text', text: results.join('\n') }]
          };
        }

        case 'check_tool_call': {
          const tool = args?.tool as string;
          const toolArgs = (args?.args as Record<string, unknown>) || {};

          const verdict = evaluateToolCall(config, { agent, tool, args: toolArgs });

          let text = `Tool: ${tool}\nAction: ${verdict.action}`;
          if (verdict.reasons.length > 0) {
            text += `\nReasons: ${verdict.reasons.join(', ')}`;
          }
          if (verdict.controls.length > 0) {
            text += `\nControls: ${verdict.controls.join(', ')}`;
          }
          if (verdict.approvalAction) {
            text += `\nApproval category: ${verdict.approvalAction}`;
          }

          return {
            content: [{ type: 'text', text }]
          };
        }

        case 'request_approval': {
          const tool = args?.tool as string;
          const toolArgs = (args?.args as Record<string, unknown>) || {};
          const summary = (args?.summary as string) || '';

          const argsHash = hashContent(JSON.stringify(toolArgs));
          const minApprovers = config.approvals?.min_approvers || 1;

          const record = requestApproval(root, {
            agent,
            tool,
            argsHash,
            summary
          }, minApprovers);

          return {
            content: [{
              type: 'text',
              text: `Approval requested\nID: ${record.id}\nStatus: ${record.status}\nMinimum approvers needed: ${record.minApprovers}`
            }]
          };
        }

        case 'approval_status': {
          const id = args?.id as string;
          const record = getApproval(root, id);

          if (!record) {
            return {
              content: [{ type: 'text', text: `Approval ${id} not found` }]
            };
          }

          let text = `Approval: ${record.id}\nStatus: ${record.status}\nTool: ${record.tool}\nAgent: ${record.agent}`;
          if (record.status === 'approved') {
            text += `\nApprovers: ${record.approvers.join(', ')}`;
          } else if (record.status === 'denied') {
            text += `\nDenied by: ${record.deniedBy}`;
            if (record.reason) text += `\nReason: ${record.reason}`;
          } else {
            text += `\nApprovers so far: ${record.approvers.length} of ${record.minApprovers}`;
          }

          return {
            content: [{ type: 'text', text }]
          };
        }

        case 'package_facts': {
          const pkg = args?.package as string;
          try {
            const packageJson = JSON.parse(readFileSync('package.json', 'utf-8'));
            const version = packageJson.dependencies?.[pkg] || packageJson.devDependencies?.[pkg];
            return {
              content: [{ type: 'text', text: `${pkg}: ${version || 'not found'}` }]
            };
          } catch {
            return {
              content: [{ type: 'text', text: `${pkg}: not found` }]
            };
          }
        }

        default:
          throw new McpError(ErrorCode.MethodNotFound, `Unknown tool: ${name}`);
      }
    } catch (error) {
      throw new McpError(
        ErrorCode.InternalError,
        `Tool execution failed: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  });

  const transport = new StdioServerTransport();
  await server.connect(transport);
}
