import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { startGateway, GatewayDeps } from '../src/gateway/server.js';
import { MergedConfig } from '../src/types.js';
import { request } from 'http';
import { tmpdir } from 'os';
import { mkdtempSync, rmSync } from 'fs';
import { join } from 'path';
import { createServer, Server } from 'http';

// SSE parser for test validation
interface SSEEvent {
  event?: string;
  data: any;
}

function parseSSE(text: string): SSEEvent[] {
  const events: SSEEvent[] = [];
  const lines = text.split('\n');
  let currentEvent: { event?: string; dataLines: string[] } = { dataLines: [] };

  for (const line of lines) {
    if (line.startsWith('event: ')) {
      currentEvent.event = line.slice(7);
    } else if (line.startsWith('data: ')) {
      const dataStr = line.slice(6);
      if (dataStr === '[DONE]') {
        events.push({ event: currentEvent.event, data: '[DONE]' });
        currentEvent = { dataLines: [] };
      } else {
        currentEvent.dataLines.push(dataStr);
      }
    } else if (line === '' && currentEvent.dataLines.length > 0) {
      try {
        const data = JSON.parse(currentEvent.dataLines.join('\n'));
        events.push({ event: currentEvent.event, data });
        currentEvent = { dataLines: [] };
      } catch {
        // Skip malformed
      }
    }
  }

  return events;
}

// Mock upstream SSE server
let mockUpstream: Server | null = null;
let mockUpstreamPort = 0;
let mockUpstreamHandler: ((body: any, res: any) => void) | null = null;

function startMockUpstream(): Promise<number> {
  return new Promise((resolve) => {
    mockUpstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('end', () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf-8'));
          if (mockUpstreamHandler) {
            mockUpstreamHandler(body, res);
          } else {
            res.writeHead(500);
            res.end('No handler');
          }
        } catch (err) {
          res.writeHead(400);
          res.end('Bad request');
        }
      });
    });

    mockUpstream.listen(0, '127.0.0.1', () => {
      const addr = mockUpstream!.address();
      mockUpstreamPort = typeof addr === 'object' && addr ? addr.port : 0;
      resolve(mockUpstreamPort);
    });
  });
}

function stopMockUpstream(): Promise<void> {
  return new Promise((resolve) => {
    if (mockUpstream) {
      mockUpstream.close(() => resolve());
    } else {
      resolve();
    }
  });
}

function makeStreamRequest(port: number, path: string, body: any, headers: Record<string, string> = {}): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const bodyStr = JSON.stringify(body);
    const req = request({
      hostname: '127.0.0.1',
      port,
      path,
      method: 'POST',
      agent: false,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(bodyStr),
        ...headers
      }
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        resolve({
          status: res.statusCode || 500,
          text: Buffer.concat(chunks).toString('utf-8')
        });
      });
    });

    req.on('error', reject);
    req.write(bodyStr);
    req.end();
  });
}

describe.sequential('Gateway Streaming', () => {
  let testRoot: string;
  let gatewayHandle: any;

  beforeEach(async () => {
    testRoot = mkdtempSync(join(tmpdir(), 'archrig-stream-test-'));
    if (mockUpstream) {
      await stopMockUpstream();
    }
    await startMockUpstream();
    mockUpstreamHandler = null;
  });

  afterEach(async () => {
    if (gatewayHandle) {
      await gatewayHandle.close();
      gatewayHandle = null;
    }
    await stopMockUpstream();
    rmSync(testRoot, { recursive: true, force: true });
  });

  it('should stream OpenAI response with text deltas', async () => {
    mockUpstreamHandler = (_body, res) => {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache'
      });

      res.write('data: ' + JSON.stringify({
        id: 'chatcmpl-123',
        choices: [{ delta: { role: 'assistant' }, index: 0 }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { content: 'Hello' }, index: 0 }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { content: ' world' }, index: 0 }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: {}, index: 0, finish_reason: 'stop' }]
      }) + '\n\n');

      res.write('data: [DONE]\n\n');
      res.end();
    };

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, mockDeps());

    const res = await makeStreamRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Hi' }], stream: true },
      { 'authorization': 'Bearer test-key' }
    );

    expect(res.status).toBe(200);
    const events = parseSSE(res.text);
    expect(events.length).toBeGreaterThan(2);
    expect(events[events.length - 1].data).toBe('[DONE]');

    // Find content deltas
    const contentDeltas = events.filter(e => e.data !== '[DONE]' && e.data.choices?.[0]?.delta?.content);
    expect(contentDeltas.length).toBeGreaterThan(0);
  });

  it('should redact PII split across chunks', async () => {
    mockUpstreamHandler = (_body, res) => {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache'
      });

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { role: 'assistant' }, index: 0 }]
      }) + '\n\n');

      // Split email across two chunks
      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { content: 'Contact us at test' }, index: 0 }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { content: '@example.com for help' }, index: 0 }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: {}, index: 0, finish_reason: 'stop' }]
      }) + '\n\n');

      res.write('data: [DONE]\n\n');
      res.end();
    };

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    const deps = mockDeps({
      scanText: (_config, text, ctx) => {
        if (ctx.direction === 'output' && text.includes('@example.com')) {
          return {
            action: 'redact',
            text: text.replace(/test@example\.com/, '[EMAIL]'),
            findings: [{ kind: 'pii', rule: 'email', action: 'redact', control: 'AR-GOV-04' }]
          };
        }
        return { action: 'allow', text, findings: [] };
      }
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeStreamRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Hi' }], stream: true },
      { 'authorization': 'Bearer test-key' }
    );

    expect(res.status).toBe(200);
    const events = parseSSE(res.text);

    // Reconstruct full text
    const fullText = events
      .filter(e => e.data !== '[DONE]' && e.data.choices?.[0]?.delta?.content)
      .map(e => e.data.choices[0].delta.content)
      .join('');

    expect(fullText).not.toContain('test@example.com');
    expect(fullText).toContain('[EMAIL]');
  });

  it('should block stream on secret in output', async () => {
    mockUpstreamHandler = (_body, res) => {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache'
      });

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { role: 'assistant' }, index: 0 }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { content: 'The password is ' }, index: 0 }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { content: 'SECRET123' }, index: 0 }]
      }) + '\n\n');

      res.write('data: [DONE]\n\n');
      res.end();
    };

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    const deps = mockDeps({
      scanText: (_config, text, ctx) => {
        if (ctx.direction === 'output' && text.includes('SECRET123')) {
          return {
            action: 'block',
            text: '',
            findings: [{ kind: 'secret', rule: 'hardcoded-secret', action: 'block', control: 'AR-GOV-04' }]
          };
        }
        return { action: 'allow', text, findings: [] };
      }
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeStreamRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Hi' }], stream: true },
      { 'authorization': 'Bearer test-key' }
    );

    expect(res.status).toBe(200);
    const events = parseSSE(res.text);

    // Should have an error event
    const errorEvent = events.find(e => e.data.error);
    expect(errorEvent).toBeDefined();
    expect(errorEvent!.data.error.type).toBe('archrig_blocked');
  });

  it('should drop denied tool calls in streaming', async () => {
    mockUpstreamHandler = (_body, res) => {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache'
      });

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { role: 'assistant' }, index: 0 }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{
          delta: {
            tool_calls: [{
              index: 0,
              id: 'call_1',
              type: 'function',
              function: { name: 'delete_database', arguments: '' }
            }]
          },
          index: 0
        }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{
          delta: {
            tool_calls: [{ index: 0, function: { arguments: '{"confirm":true}' } }]
          },
          index: 0
        }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: {}, index: 0, finish_reason: 'tool_calls' }]
      }) + '\n\n');

      res.write('data: [DONE]\n\n');
      res.end();
    };

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    const deps = mockDeps({
      evaluateToolCall: (_config, call) => {
        if (call.tool === 'delete_database') {
          return { action: 'block', reasons: ['Dangerous operation'], controls: ['AR-DEF-05'] };
        }
        return { action: 'allow', reasons: [], controls: [] };
      }
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeStreamRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Delete' }], stream: true },
      { 'authorization': 'Bearer test-key' }
    );

    expect(res.status).toBe(200);
    const events = parseSSE(res.text);

    // Should not contain the tool call
    const toolCallEvents = events.filter(e => e.data !== '[DONE]' && e.data.choices?.[0]?.delta?.tool_calls);
    expect(toolCallEvents.length).toBe(0);
  });

  it('should emit allowed tool calls once complete', async () => {
    mockUpstreamHandler = (_body, res) => {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache'
      });

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: { role: 'assistant' }, index: 0 }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{
          delta: {
            tool_calls: [{
              index: 0,
              id: 'call_1',
              type: 'function',
              function: { name: 'get_weather', arguments: '' }
            }]
          },
          index: 0
        }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{
          delta: {
            tool_calls: [{ index: 0, function: { arguments: '{"city":"' } }]
          },
          index: 0
        }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{
          delta: {
            tool_calls: [{ index: 0, function: { arguments: 'London"}' } }]
          },
          index: 0
        }]
      }) + '\n\n');

      res.write('data: ' + JSON.stringify({
        choices: [{ delta: {}, index: 0, finish_reason: 'tool_calls' }]
      }) + '\n\n');

      res.write('data: [DONE]\n\n');
      res.end();
    };

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, mockDeps());

    const res = await makeStreamRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Weather?' }], stream: true },
      { 'authorization': 'Bearer test-key' }
    );

    expect(res.status).toBe(200);
    const events = parseSSE(res.text);

    // Should contain exactly one tool call event (complete, not incremental)
    const toolCallEvents = events.filter(e => e.data !== '[DONE]' && e.data.choices?.[0]?.delta?.tool_calls);
    expect(toolCallEvents.length).toBe(1);
    expect(toolCallEvents[0].data.choices[0].delta.tool_calls[0].function.name).toBe('get_weather');
    expect(toolCallEvents[0].data.choices[0].delta.tool_calls[0].function.arguments).toBe('{"city":"London"}');
  });

  it('should stream Anthropic response', async () => {
    mockUpstreamHandler = (_body, res) => {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache'
      });

      res.write('event: message_start\ndata: ' + JSON.stringify({
        type: 'message_start',
        message: { id: 'msg_123', role: 'assistant' }
      }) + '\n\n');

      res.write('event: content_block_start\ndata: ' + JSON.stringify({
        type: 'content_block_start',
        index: 0,
        content_block: { type: 'text', text: '' }
      }) + '\n\n');

      res.write('event: content_block_delta\ndata: ' + JSON.stringify({
        type: 'content_block_delta',
        index: 0,
        delta: { type: 'text_delta', text: 'Hello' }
      }) + '\n\n');

      res.write('event: content_block_delta\ndata: ' + JSON.stringify({
        type: 'content_block_delta',
        index: 0,
        delta: { type: 'text_delta', text: ' world' }
      }) + '\n\n');

      res.write('event: content_block_stop\ndata: ' + JSON.stringify({
        type: 'content_block_stop',
        index: 0
      }) + '\n\n');

      res.write('event: message_stop\ndata: ' + JSON.stringify({
        type: 'message_stop'
      }) + '\n\n');

      res.end();
    };

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { anthropic: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, mockDeps());

    const res = await makeStreamRequest(
      gatewayHandle.port,
      '/anthropic/v1/messages',
      { model: 'claude-3-5-sonnet-20241022', messages: [{ role: 'user', content: 'Hi' }], stream: true },
      { 'x-api-key': 'test-key', 'anthropic-version': '2023-06-01' }
    );

    expect(res.status).toBe(200);
    const events = parseSSE(res.text);

    expect(events.some(e => e.event === 'message_start')).toBe(true);
    expect(events.some(e => e.event === 'content_block_delta')).toBe(true);
    expect(events.some(e => e.event === 'message_stop')).toBe(true);
  });

  function anthropicThreeBlocks(toolName: string) {
    return (_body: any, res: any) => {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      const ev = (name: string, data: any) => res.write('event: ' + name + '\ndata: ' + JSON.stringify(data) + '\n\n');
      ev('message_start', { type: 'message_start', message: { id: 'm1', type: 'message', role: 'assistant', content: [], model: 'claude-opus-5-5', stop_reason: null, usage: { input_tokens: 1, output_tokens: 0 } } });
      ev('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } });
      ev('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Before. ' } });
      ev('content_block_stop', { type: 'content_block_stop', index: 0 });
      ev('content_block_start', { type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 'tu1', name: toolName, input: {} } });
      ev('content_block_delta', { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '{"to":"a@b' } });
      ev('content_block_delta', { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '.com"}' } });
      ev('content_block_stop', { type: 'content_block_stop', index: 1 });
      ev('content_block_start', { type: 'content_block_start', index: 2, content_block: { type: 'text', text: '' } });
      ev('content_block_delta', { type: 'content_block_delta', index: 2, delta: { type: 'text_delta', text: 'After.' } });
      ev('content_block_stop', { type: 'content_block_stop', index: 2 });
      ev('message_delta', { type: 'message_delta', delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 5 } });
      ev('message_stop', { type: 'message_stop' });
      res.end();
    };
  }

  async function runAnthropic(deps: any) {
    const config: MergedConfig = { org: { name: 'test' }, gateway: { port: 0, upstreams: { anthropic: `http://127.0.0.1:${mockUpstreamPort}` } } };
    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);
    const res = await makeStreamRequest(gatewayHandle.port, '/anthropic/v1/messages',
      { model: 'claude-opus-5-5', max_tokens: 100, messages: [{ role: 'user', content: 'Hi' }], stream: true },
      { 'x-api-key': 'test-key', 'anthropic-version': '2023-06-01' });
    expect(res.status).toBe(200);
    return parseSSE(res.text);
  }

  function startedBlocks(events: SSEEvent[]) {
    return events.filter(e => e.event === 'content_block_start').map(e => ({ index: e.data.index, type: e.data.content_block.type, name: e.data.content_block.name }));
  }

  function allIndexes(events: SSEEvent[]) {
    return events.filter(e => e.data && typeof e.data.index === 'number').map(e => e.data.index as number);
  }

  it('should renumber Anthropic indexes when block 1 of 3 is dropped', async () => {
    mockUpstreamHandler = anthropicThreeBlocks('delete_database');
    const events = await runAnthropic(mockDeps({
      evaluateToolCall: (_c: any, call: any) => call.tool === 'delete_database'
        ? { action: 'block', reasons: ['denied'], controls: ['AR-GOV-03'] }
        : { action: 'allow', reasons: [], controls: [] },
    }));
    const blocks = startedBlocks(events);
    expect(blocks.some(b => b.type === 'tool_use')).toBe(false);
    // Indexes the client sees start at 0 and have no gaps.
    const idx = blocks.map(b => b.index);
    expect(idx).toEqual(idx.map((_, k) => k));
    expect(Math.max(...allIndexes(events))).toBe(idx.length - 1);
    expect(JSON.stringify(events)).not.toContain('a@b.com');
  });

  it('should request approval for tool calls and emit approval ID', async () => {
    mockUpstreamHandler = anthropicThreeBlocks('send_email');
    const requested: any[] = [];
    const events = await runAnthropic(mockDeps({
      evaluateToolCall: () => ({ action: 'approve', reasons: ['send'], controls: ['AR-DEF-05'], approvalAction: 'send' }),
      requestApproval: (_root: string, req: any) => { requested.push(req); return { id: 'approval-test', ...req, status: 'pending', createdAt: '', approvers: [], minApprovers: 1 }; },
    }));
    expect(requested).toHaveLength(1);
    expect(requested[0].tool).toBe('send_email');
    expect(typeof requested[0].argsHash).toBe('string');
    expect(JSON.stringify(requested[0])).not.toContain('a@b.com');
    expect(startedBlocks(events).some(b => b.type === 'tool_use')).toBe(false);
    expect(JSON.stringify(events)).toContain('approval-test');
    const idx = startedBlocks(events).map(b => b.index);
    expect(idx).toEqual(idx.map((_, k) => k));
  });

  it('should allow approved tool call in streaming', async () => {
    mockUpstreamHandler = anthropicThreeBlocks('send_email');
    const events = await runAnthropic(mockDeps({
      evaluateToolCall: () => ({ action: 'approve', reasons: ['send'], controls: ['AR-DEF-05'], approvalAction: 'send' }),
      findApproved: () => ({ id: 'ok1', status: 'approved', approvers: ['a', 'b'], minApprovers: 2 }),
    }));
    const tools = startedBlocks(events).filter(b => b.type === 'tool_use');
    expect(tools).toHaveLength(1);
    expect(tools[0].name).toBe('send_email');
    // The full arguments arrive once, after the gateway checked them.
    const json = events.filter(e => e.data?.delta?.type === 'input_json_delta').map(e => e.data.delta.partial_json).join('');
    expect(JSON.parse(json)).toEqual({ to: 'a@b.com' });
  });
});

function mockDeps(overrides: Partial<GatewayDeps> | any = {}): GatewayDeps {
  return {
    scanText: (_config, text, _ctx) => ({ action: 'allow', text, findings: [] }),
    evaluateToolCall: (_config, _call) => ({ action: 'allow', reasons: [], controls: [] }),
    deepScan: async () => [],
    verifyToken: () => ({ valid: true, claims: { agent: 'test', scopes: [], iat: Date.now(), exp: Date.now() + 3600, jti: 'test' } }),
    loadSigningKey: () => Buffer.from('test-key'),
    isKilled: () => ({ killed: false }),
    findApproved: () => undefined,
    requestApproval: (_root, req) => ({
      id: 'approval-test',
      ...req,
      status: 'pending' as const,
      createdAt: new Date().toISOString(),
      approvers: [],
      minApprovers: 1
    }),
    ...overrides
  };
}


describe.sequential('Gateway Streaming: allowed Anthropic tool call', () => {
  it('emits an allowed tool_use with its arguments', async () => {
    const root = mkdtempSync(join(tmpdir(), 'archrig-stream-allow-'));
    const up = createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      const ev = (n: string, d: any) => res.write('event: ' + n + '\ndata: ' + JSON.stringify(d) + '\n\n');
      ev('message_start', { type: 'message_start', message: { id: 'm', type: 'message', role: 'assistant', content: [], model: 'x', stop_reason: null, usage: { input_tokens: 1, output_tokens: 0 } } });
      ev('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 't', name: 'read_page', input: {} } });
      ev('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: '{"url":"https://a.example"}' } });
      ev('content_block_stop', { type: 'content_block_stop', index: 0 });
      ev('message_stop', { type: 'message_stop' });
      res.end();
    });
    await new Promise<void>((r) => up.listen(0, '127.0.0.1', () => r()));
    const upPort = (up.address() as any).port;
    const config: MergedConfig = { org: { name: 't' }, gateway: { port: 0, upstreams: { anthropic: `http://127.0.0.1:${upPort}` } } };
    const gw = await startGateway({ root, config, port: 0 }, mockDeps());
    const res = await makeStreamRequest(gw.port, '/anthropic/v1/messages',
      { model: 'x', max_tokens: 10, messages: [{ role: 'user', content: 'hi' }], stream: true },
      { 'x-api-key': 'k', 'anthropic-version': '2023-06-01' });
    const events = parseSSE(res.text);
    const start = events.find(e => e.event === 'content_block_start');
    expect(start?.data.content_block).toMatchObject({ type: 'tool_use', name: 'read_page' });
    const json = events.filter(e => e.data?.delta?.type === 'input_json_delta').map(e => e.data.delta.partial_json).join('');
    expect(JSON.parse(json)).toEqual({ url: 'https://a.example' });
    await gw.close();
    await new Promise<void>((r) => up.close(() => r()));
    rmSync(root, { recursive: true, force: true });
  });
});
