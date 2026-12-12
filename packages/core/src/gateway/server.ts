import { createServer, IncomingMessage, ServerResponse, Server, request as httpRequest } from 'http';
import { request as httpsRequest } from 'https';
import { createHash } from 'crypto';
import { MergedConfig } from '../types.js';
import { AuditLedger } from '../ledger/index.js';
import { EVENTS, hashContent, ledgerPath } from '../runtime/contracts.js';
import type { scanText, evaluateToolCall } from '../runtime/engine.js';
import type { deepScan } from '../runtime/model-detector.js';
import type { verifyToken, loadSigningKey } from '../identity/tokens.js';
import { GatewayLimiter, capOutputTokens, totalTokens, StreamUsage } from './limits.js';
import { checkAgent, limitsFor, type TaskScope } from '../identity/register.js';
import { join } from 'path';
import type { isKilled } from '../control/killswitch.js';
import type { findApproved, requestApproval } from '../approvals/queue.js';
import { processStreamingResponse, scanToolResult } from './stream.js';

export interface GatewayOptions {
  root: string;
  config: MergedConfig;
  port?: number;
  host?: string;
}

export interface GatewayDeps {
  scanText: typeof scanText;
  evaluateToolCall: typeof evaluateToolCall;
  deepScan: typeof deepScan;
  verifyToken: typeof verifyToken;
  loadSigningKey: typeof loadSigningKey;
  isKilled: (root: string, agent?: string, config?: any) => ReturnType<typeof isKilled> | Promise<ReturnType<typeof isKilled>>;
  findApproved: (root: string, agent: string, tool: string, argsHash: string, config?: any) => ReturnType<typeof findApproved> | Promise<ReturnType<typeof findApproved>>;
  requestApproval: typeof requestApproval;
}

interface GatewayHandle {
  port: number;
  close: () => Promise<void>;
}

const OPENAI_ROUTE = '/openai/v1/chat/completions';
const ANTHROPIC_ROUTE = '/anthropic/v1/messages';

export async function startGateway(opts: GatewayOptions, deps?: GatewayDeps): Promise<GatewayHandle> {
  const realDeps = deps || await loadRealDeps();
  const port = opts.port ?? opts.config.gateway?.port ?? 8787;
  const host = opts.host || '127.0.0.1';

  const ledger = new AuditLedger(ledgerPath(opts.root, opts.config.ledger?.path));
  // With a register in strict mode, names must come from signed tokens, never a header the caller picks.
  const requireToken = Boolean(opts.config.identity?.required || opts.config.identity?.registered_only);
  const signingKey = requireToken ? realDeps.loadSigningKey(opts.root) : Buffer.alloc(0);
  const limiter = new GatewayLimiter(join(opts.root, '.archrig', 'gateway-usage.json'));

  let server: Server | null = null;

  const handler = (req: IncomingMessage, res: ServerResponse) => {
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200);
      res.end('ok');
      return;
    }

    if (req.method === 'GET' && req.url === '/status') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'running' }));
      return;
    }

    if (req.method === 'POST' && (req.url === OPENAI_ROUTE || req.url === ANTHROPIC_ROUTE)) {
      handleProxyRequest(req, res, opts, realDeps, ledger, signingKey, limiter).catch((err) => {
        console.error('Gateway error:', err);
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { type: 'internal_error', message: 'Internal server error' } }));
        }
      });
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  };

  server = createServer(handler);

  const handle = await new Promise<GatewayHandle>((resolve, reject) => {
    server!.listen(port, host, () => {
      const addr = server!.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        port: actualPort,
        close: () => new Promise<void>((resolveClose) => {
          server!.close(() => resolveClose());
        })
      });
    });

    server!.on('error', reject);
  });

  return handle;
}

async function handleProxyRequest(
  req: IncomingMessage,
  res: ServerResponse,
  opts: GatewayOptions,
  deps: GatewayDeps,
  ledger: AuditLedger,
  signingKey: Buffer,
  limiter: GatewayLimiter
): Promise<void> {
  const startTime = Date.now();
  const isOpenAI = req.url === OPENAI_ROUTE;

  // Read the whole body before any reply, so early 401, 403 and 503 answers reach the client
  // instead of a connection reset.
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > 10 * 1024 * 1024) {
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { type: 'request_too_large', message: 'Request body over 10 MB' } }));
      return;
    }
    chunks.push(chunk as Buffer);
  }
  let body: any;
  try {
    body = JSON.parse(Buffer.concat(chunks).toString('utf-8'));
  } catch {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { type: 'invalid_request_error', message: 'Body must be JSON' } }));
    return;
  }

  // Verify agent identity
  let agent = 'unknown';
  let task: TaskScope | undefined;
  if (opts.config.identity?.required || opts.config.identity?.registered_only) {
    const token = req.headers['x-archrig-agent-token'] as string;
    if (!token) {
      ledger.append(EVENTS.tokenRejected, { reason: 'missing', timestamp: new Date().toISOString() });
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { type: 'authentication_error', message: 'x-archrig-agent-token header required' } }));
      return;
    }

    const result = deps.verifyToken(signingKey, token);
    if (!result.valid) {
      ledger.append(EVENTS.tokenRejected, { reason: result.error, timestamp: new Date().toISOString() });
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { type: 'authentication_error', message: 'Invalid token' } }));
      return;
    }

    agent = result.claims!.agent;
    task = result.claims!.task;
  } else {
    agent = (req.headers['x-archrig-agent'] as string) || 'unknown';
  }

  // Check kill switch
  const killState = await deps.isKilled(opts.root, agent, opts.config);
  if (killState.killed) {
    ledger.append(EVENTS.gatewayRequest, {
      agent,
      status: 'killed',
      reason: killState.reason,
      timestamp: new Date().toISOString()
    });
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { type: 'service_unavailable', message: 'Agent is stopped' } }));
    return;
  }


  // AI agent register (ISM-2134): unregistered or expired agents are refused.
  const reg = checkAgent(opts.config, agent);
  const refuse = (status: number, type: string, message: string, extra: Record<string, string> = {}) => {
    ledger.append(EVENTS.gatewayRequest, { agent, status: type, reason: message, model: body.model, timestamp: new Date().toISOString() });
    res.writeHead(status, { 'Content-Type': 'application/json', ...extra });
    res.end(JSON.stringify({ error: { type, message } }));
  };
  if (!reg.ok) return refuse(403, 'archrig_unregistered_agent', reg.reason!);
  if (reg.entry?.models && !reg.entry.models.includes(String(body.model))) {
    return refuse(403, 'archrig_model_not_allowed', `Model ${body.model} is not in the register entry for ${reg.entry.id}`);
  }

  // Rate and resource limits (ISM-2090, ISM-2091).
  const limits = limitsFor(opts.config, reg.entry);
  const gate = limiter.begin(agent, limits);
  if (!gate.ok) return refuse(gate.status!, 'rate_limit_error', gate.reason!, { 'Retry-After': String(gate.retryAfterSeconds ?? 1) });
  capOutputTokens(body, isOpenAI, limits.max_output_tokens);
  if (isOpenAI && body.stream === true && limits.tokens_per_day !== undefined) {
    body.stream_options = { ...(body.stream_options ?? {}), include_usage: true };
  }
  let tokensUsed = 0;
  let finished = false;
  const done = () => { if (!finished) { finished = true; limiter.finish(agent, tokensUsed); } };
  res.on('close', done);

  // Tool calls in this request are judged with the token's task scope.
  if (task) {
    const base = deps;
    deps = { ...deps, evaluateToolCall: (c, call) => base.evaluateToolCall(c, { ...call, task }) };
  }

  // Scan input messages
  const messages = body.messages || [];
  const scanResults = await scanInputMessages(messages, opts.config, deps, opts.root, isOpenAI);

  if (scanResults.blocked) {
    ledger.append(EVENTS.gatewayRequest, {
      agent,
      status: 'blocked',
      reasons: scanResults.reasons,
      controls: scanResults.controls,
      timestamp: new Date().toISOString()
    });
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      error: {
        type: 'archrig_blocked',
        reasons: scanResults.reasons,
        controls: scanResults.controls
      }
    }));
    return;
  }

  // Apply redactions to messages
  body.messages = scanResults.messages;

  // Forward to upstream
  const upstream = isOpenAI
    ? (opts.config.gateway?.upstreams?.openai || 'https://api.openai.com')
    : (opts.config.gateway?.upstreams?.anthropic || 'https://api.anthropic.com');

  const upstreamPath = isOpenAI ? '/v1/chat/completions' : '/v1/messages';
  const forwardBody = JSON.stringify(body);

  // Handle streaming
  if (body.stream === true) {
    await handleStreamingRequest(
      upstream,
      upstreamPath,
      forwardBody,
      req.headers,
      isOpenAI,
      res,
      agent,
      body.model,
      opts,
      deps,
      ledger,
      startTime,
      (n) => { tokensUsed = n; }
    );
    return;
  }

  // Non-streaming path
  let upstreamResp: { status: number; body: string };
  try {
    upstreamResp = await forwardRequest(
      upstream,
      upstreamPath,
      forwardBody,
      req.headers,
      isOpenAI
    );
  } catch (err) {
    console.error('Upstream request failed:', err);
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { type: 'upstream_error', message: 'Failed to reach upstream API' } }));
    return;
  }

  // Process response
  let responseBody: any;
  try {
    responseBody = JSON.parse(upstreamResp.body);
  } catch (err) {
    console.error('Failed to parse upstream response:', upstreamResp.body);
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { type: 'upstream_error', message: 'Invalid response from upstream' } }));
    return;
  }

  const processedResp = await processResponse(responseBody, agent, opts, deps, isOpenAI);
  tokensUsed = totalTokens(responseBody?.usage);

  // Log to ledger
  const latency = Date.now() - startTime;
  ledger.append(EVENTS.gatewayRequest, {
    agent,
    route: req.url,
    model: body.model,
    requestHash: hashContent(forwardBody),
    responseHash: hashContent(JSON.stringify(processedResp.body)),
    upstreamStatus: upstreamResp.status,
    latencyMs: latency,
    decisions: processedResp.decisions,
    controls: processedResp.controls,
    usage: extractUsage(processedResp.body, isOpenAI)
  });

  // Send response
  const responseStr = JSON.stringify(processedResp.body);
  res.writeHead(upstreamResp.status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(responseStr)
  });
  res.end(responseStr);
}

async function scanInputMessages(
  messages: any[],
  config: MergedConfig,
  deps: GatewayDeps,
  root: string,
  isOpenAI: boolean
): Promise<{ blocked: boolean; reasons: string[]; controls: string[]; messages: any[] }> {
  const reasons: string[] = [];
  const controls: string[] = [];
  const scannedMessages = [];

  for (const msg of messages) {
    const scannedMsg = { ...msg };

    if (isOpenAI) {
      // OpenAI format: system, user, assistant, tool
      if (msg.role === 'tool') {
        // Tool results are untrusted - scan with both pattern and model detection
        const scanResult = await scanToolResult(config, msg.content || '', root, {
          scanText: deps.scanText,
          evaluateToolCall: deps.evaluateToolCall,
          deepScan: deps.deepScan
        });

        if (scanResult.blocked) {
          return { blocked: true, reasons: scanResult.reasons, controls: scanResult.controls, messages: [] };
        }

        const verdict = deps.scanText(config, msg.content || '', { direction: 'input', source: 'untrusted' });
        scannedMsg.content = verdict.text;
      } else if (typeof msg.content === 'string') {
        const verdict = deps.scanText(config, msg.content, { direction: 'input' });
        if (verdict.action === 'block') {
          return { blocked: true, reasons: verdict.findings.map(f => f.rule), controls: verdict.findings.map(f => f.control), messages: [] };
        }
        scannedMsg.content = verdict.text;
      }
    } else {
      // Anthropic format: array of content blocks
      if (Array.isArray(msg.content)) {
        const scannedContent = [];
        for (const block of msg.content) {
          if (block.type === 'text') {
            const verdict = deps.scanText(config, block.text, { direction: 'input' });
            if (verdict.action === 'block') {
              return { blocked: true, reasons: verdict.findings.map(f => f.rule), controls: verdict.findings.map(f => f.control), messages: [] };
            }
            scannedContent.push({ ...block, text: verdict.text });
          } else if (block.type === 'tool_result') {
            const textContent = block.content?.find((c: any) => c.type === 'text')?.text || '';

            // Tool results are untrusted - scan with both pattern and model detection
            const scanResult = await scanToolResult(config, textContent, root, {
              scanText: deps.scanText,
              evaluateToolCall: deps.evaluateToolCall,
              deepScan: deps.deepScan
            });

            if (scanResult.blocked) {
              return { blocked: true, reasons: scanResult.reasons, controls: scanResult.controls, messages: [] };
            }

            const verdict = deps.scanText(config, textContent, { direction: 'input', source: 'untrusted' });
            scannedContent.push({
              ...block,
              content: [{ type: 'text', text: verdict.text }]
            });
          } else {
            scannedContent.push(block);
          }
        }
        scannedMsg.content = scannedContent;
      }
    }

    scannedMessages.push(scannedMsg);
  }

  return { blocked: false, reasons, controls, messages: scannedMessages };
}

async function processResponse(
  body: any,
  agent: string,
  opts: GatewayOptions,
  deps: GatewayDeps,
  isOpenAI: boolean
): Promise<{ body: any; decisions: string[]; controls: string[] }> {
  const decisions: string[] = [];
  const controls: string[] = [];

  if (isOpenAI) {
    // Process OpenAI response
    if (body.choices) {
      for (const choice of body.choices) {
        const message = choice.message;

        // Redact assistant text
        if (message.content) {
          const verdict = deps.scanText(opts.config, message.content, { direction: 'output' });
          message.content = verdict.text;
          if (verdict.findings.length > 0) {
            decisions.push('redacted_output');
            controls.push(...verdict.findings.map(f => f.control));
          }
        }

        // Check tool calls
        if (message.tool_calls) {
          const processedCalls = [];
          let allRemoved = true;

          for (const call of message.tool_calls) {
            const args = JSON.parse(call.function.arguments);
            const argsHash = createHash('sha256').update(JSON.stringify(args)).digest('hex');

            const verdict = deps.evaluateToolCall(opts.config, {
              agent,
              tool: call.function.name,
              args
            });

            if (verdict.action === 'block') {
              decisions.push('blocked_tool');
              controls.push(...verdict.controls);
              message.content = (message.content || '') + `\n\n[Tool ${call.function.name} was blocked by ArchRig: ${verdict.reasons.join(', ')}]`;
            } else if (verdict.action === 'approve') {
              const existing = await deps.findApproved(opts.root, agent, call.function.name, argsHash, opts.config);
              if (existing) {
                processedCalls.push(call);
                allRemoved = false;
              } else {
                const approval = deps.requestApproval(opts.root, {
                  agent,
                  tool: call.function.name,
                  argsHash,
                  action: verdict.approvalAction,
                  summary: `${call.function.name}(${Object.keys(args).slice(0, 2).join(', ')}...)`
                }, undefined, undefined, opts.config);
                decisions.push('requires_approval');
                controls.push(...verdict.controls);
                message.content = (message.content || '') + `\n\n[Tool ${call.function.name} requires approval. Run: archrig approvals approve ${approval.id}]`;
              }
            } else {
              processedCalls.push(call);
              allRemoved = false;
            }
          }

          message.tool_calls = processedCalls.length > 0 ? processedCalls : undefined;
          if (allRemoved) {
            choice.finish_reason = 'stop';
          }
        }
      }
    }
  } else {
    // Process Anthropic response
    if (body.content) {
      const processedContent = [];
      let allToolsRemoved = true;

      for (const block of body.content) {
        if (block.type === 'text') {
          const verdict = deps.scanText(opts.config, block.text, { direction: 'output' });
          block.text = verdict.text;
          if (verdict.findings.length > 0) {
            decisions.push('redacted_output');
            controls.push(...verdict.findings.map(f => f.control));
          }
          processedContent.push(block);
        } else if (block.type === 'tool_use') {
          const argsHash = createHash('sha256').update(JSON.stringify(block.input)).digest('hex');

          const verdict = deps.evaluateToolCall(opts.config, {
            agent,
            tool: block.name,
            args: block.input
          });

          if (verdict.action === 'block') {
            decisions.push('blocked_tool');
            controls.push(...verdict.controls);
            processedContent.push({
              type: 'text',
              text: `[Tool ${block.name} was blocked by ArchRig: ${verdict.reasons.join(', ')}]`
            });
          } else if (verdict.action === 'approve') {
            const existing = await deps.findApproved(opts.root, agent, block.name, argsHash, opts.config);
            if (existing) {
              processedContent.push(block);
              allToolsRemoved = false;
            } else {
              const approval = deps.requestApproval(opts.root, {
                agent,
                tool: block.name,
                argsHash,
                action: verdict.approvalAction,
                summary: `${block.name}(${Object.keys(block.input).slice(0, 2).join(', ')}...)`
              }, undefined, undefined, opts.config);
              decisions.push('requires_approval');
              controls.push(...verdict.controls);
              processedContent.push({
                type: 'text',
                text: `[Tool ${block.name} requires approval. Run: archrig approvals approve ${approval.id}]`
              });
            }
          } else {
            processedContent.push(block);
            allToolsRemoved = false;
          }
        } else {
          processedContent.push(block);
        }
      }

      body.content = processedContent;
      if (allToolsRemoved && body.stop_reason === 'tool_use') {
        body.stop_reason = 'end_turn';
      }
    }
  }

  return { body, decisions, controls };
}

function forwardRequest(
  upstream: string,
  path: string,
  body: string,
  headers: IncomingMessage['headers'],
  isOpenAI: boolean
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const url = new URL(path, upstream);
    const forwardHeaders: Record<string, string> = {};

    // Forward auth headers
    if (headers['authorization']) {
      forwardHeaders['Authorization'] = headers['authorization'] as string;
    }
    if (headers['x-api-key']) {
      forwardHeaders['x-api-key'] = headers['x-api-key'] as string;
    }
    if (headers['anthropic-version']) {
      forwardHeaders['anthropic-version'] = headers['anthropic-version'] as string;
    }

    forwardHeaders['Content-Type'] = 'application/json';
    forwardHeaders['Content-Length'] = Buffer.byteLength(body).toString();

    const requestFn = url.protocol === 'https:' ? httpsRequest : httpRequest;

    const req = requestFn(url, {
      method: 'POST',
      headers: forwardHeaders
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        resolve({
          status: res.statusCode || 200,
          body: Buffer.concat(chunks).toString('utf-8')
        });
      });
    });

    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function handleStreamingRequest(
  upstream: string,
  path: string,
  body: string,
  headers: IncomingMessage['headers'],
  isOpenAI: boolean,
  res: ServerResponse,
  agent: string,
  model: string,
  opts: GatewayOptions,
  deps: GatewayDeps,
  ledger: AuditLedger,
  startTime: number,
  onUsage: (tokens: number) => void = () => {}
): Promise<void> {
  const url = new URL(path, upstream);
  const usage = new StreamUsage();
  const forwardHeaders: Record<string, string> = {};

  if (headers['authorization']) {
    forwardHeaders['Authorization'] = headers['authorization'] as string;
  }
  if (headers['x-api-key']) {
    forwardHeaders['x-api-key'] = headers['x-api-key'] as string;
  }
  if (headers['anthropic-version']) {
    forwardHeaders['anthropic-version'] = headers['anthropic-version'] as string;
  }

  forwardHeaders['Content-Type'] = 'application/json';
  forwardHeaders['Content-Length'] = Buffer.byteLength(body).toString();

  const requestFn = url.protocol === 'https:' ? httpsRequest : httpRequest;

  const upstreamReq = requestFn(url, {
    method: 'POST',
    headers: forwardHeaders
  }, async (upstreamResp) => {
    // Set up SSE response headers
    res.writeHead(upstreamResp.statusCode || 200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive'
    });

    try {
      const stats = await processStreamingResponse(
        upstreamResp,
        isOpenAI,
        opts.config,
        agent,
        opts.root,
        { scanText: deps.scanText, evaluateToolCall: deps.evaluateToolCall, deepScan: deps.deepScan },
        (chunk: string) => {
          usage.feed(chunk);
          res.write(chunk);
        },
        deps.findApproved,
        deps.requestApproval
      );

      onUsage(usage.total());
      res.end();

      // Log to ledger
      const latency = Date.now() - startTime;
      ledger.append(EVENTS.gatewayRequest, {
        agent,
        route: isOpenAI ? '/openai/v1/chat/completions' : '/anthropic/v1/messages',
        model,
        requestHash: hashContent(body),
        stream: true,
        latencyMs: latency,
        redactions: stats.textRedactions,
        toolCallsDropped: stats.toolCallsDropped,
        toolCallsHeld: stats.toolCallsHeld,
        secretsBlocked: stats.secretsBlocked,
        tokens: usage.total()
      });
    } catch (err) {
      console.error('Streaming processing error:', err);
      if (!res.writableEnded) {
        res.end();
      }
    }
  });

  upstreamReq.on('error', (err) => {
    console.error('Upstream streaming request failed:', String(err?.message ?? err).replace(/[\r\n]+/g, ' ').slice(0, 300));
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { type: 'upstream_error', message: 'Failed to reach upstream API' } }));
    } else if (!res.writableEnded) {
      res.end();
    }
  });

  upstreamReq.write(body);
  upstreamReq.end();
}

function extractUsage(body: any, isOpenAI: boolean): Record<string, number> {
  if (isOpenAI && body.usage) {
    return {
      promptTokens: body.usage.prompt_tokens,
      completionTokens: body.usage.completion_tokens,
      totalTokens: body.usage.total_tokens
    };
  }

  if (!isOpenAI && body.usage) {
    return {
      inputTokens: body.usage.input_tokens,
      outputTokens: body.usage.output_tokens
    };
  }

  return {};
}

async function loadRealDeps(): Promise<GatewayDeps> {
  // Dynamic imports to avoid circular dependencies
  const [engine, modelDetector, identity, killswitch, approvals] = await Promise.all([
    import('../runtime/engine.js'),
    import('../runtime/model-detector.js'),
    import('../identity/tokens.js'),
    import('../control/killswitch.js'),
    import('../approvals/queue.js')
  ]);

  return {
    scanText: engine.scanText,
    evaluateToolCall: engine.evaluateToolCall,
    deepScan: modelDetector.deepScan,
    verifyToken: identity.verifyToken,
    loadSigningKey: identity.loadSigningKey,
    isKilled: killswitch.isKilledWithRemote,
    findApproved: approvals.findApprovedWithRemote,
    requestApproval: approvals.requestApproval
  };
}
