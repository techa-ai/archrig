import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { startGateway, GatewayDeps } from '../src/gateway/server.js';
import { MergedConfig } from '../src/types.js';
import { TextVerdict, ToolVerdict } from '../src/runtime/contracts.js';
import { request } from 'http';
import { tmpdir } from 'os';
import { mkdtempSync, rmSync } from 'fs';
import { join } from 'path';
import { createServer, Server } from 'http';

// Mock upstream server
let mockUpstream: Server | null = null;
let mockUpstreamPort = 0;
let mockUpstreamResponses: any[] = [];

function startMockUpstream(): Promise<number> {
  return new Promise((resolve) => {
    mockUpstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('error', (err) => {
        console.error('Mock upstream request error:', err);
        res.writeHead(500);
        res.end(JSON.stringify({ error: 'Request error' }));
      });
      req.on('end', () => {
        try {
          const body = Buffer.concat(chunks).toString('utf-8');
          const response = mockUpstreamResponses.shift();

          if (response) {
            res.writeHead(response.status || 200, { 'Content-Type': 'application/json', 'Content-Length': JSON.stringify(response.body).length });
            res.end(JSON.stringify(response.body));
          } else {
            const errorBody = JSON.stringify({ error: 'No mock response configured' });
            res.writeHead(500, { 'Content-Type': 'application/json', 'Content-Length': errorBody.length });
            res.end(errorBody);
          }
        } catch (err) {
          console.error('Mock upstream error:', err);
          const errorBody = JSON.stringify({ error: 'Internal error' });
          res.writeHead(500, { 'Content-Type': 'application/json', 'Content-Length': errorBody.length });
          res.end(errorBody);
        }
      });
    });

    mockUpstream.on('error', (err) => {
      console.error('Mock upstream server error:', err);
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

function makeRequest(port: number, path: string, body: any, headers: Record<string, string> = {}): Promise<{ status: number; body: any }> {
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
        const responseText = Buffer.concat(chunks).toString('utf-8');
        try {
          resolve({
            status: res.statusCode || 500,
            body: JSON.parse(responseText)
          });
        } catch (err) {
          resolve({
            status: res.statusCode || 500,
            body: { error: 'Invalid JSON', text: responseText }
          });
        }
      });
    });

    req.on('error', reject);
    req.write(bodyStr);
    req.end();
  });
}

describe.sequential('Gateway', () => {
  let testRoot: string;
  let gatewayHandle: any;

  beforeEach(async () => {
    testRoot = mkdtempSync(join(tmpdir(), 'archrig-gateway-test-'));
    if (mockUpstream) {
      await stopMockUpstream();
    }
    await startMockUpstream();
    mockUpstreamResponses = [];
  });

  afterEach(async () => {
    if (gatewayHandle) {
      await gatewayHandle.close();
      gatewayHandle = null;
    }
    await stopMockUpstream();
    rmSync(testRoot, { recursive: true, force: true });
  });

  it('should start and respond to healthz', async () => {
    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: { port: 0 }
    };

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, mockDeps());

    const res = await new Promise<{ status: number; body: string }>((resolve) => {
      const req = request({
        hostname: '127.0.0.1',
        port: gatewayHandle.port,
        path: '/healthz',
        method: 'GET'
      }, (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          resolve({
            status: response.statusCode || 500,
            body: Buffer.concat(chunks).toString('utf-8')
          });
        });
      });
      req.end();
    });

    expect(res.status).toBe(200);
    expect(res.body).toBe('ok');
  });

  it('should forward OpenAI request and response', async () => {
    mockUpstreamResponses.push({
      body: {
        id: 'test-123',
        choices: [{ message: { role: 'assistant', content: 'Hello' }, finish_reason: 'stop' }],
        usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 }
      }
    });

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, mockDeps());

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Hi' }] },
      { 'authorization': 'Bearer test-key' }
    );

    expect(res.status).toBe(200);
    expect(res.body.choices[0].message.content).toBe('Hello');
  });

  it('should forward Anthropic request and response', async () => {
    mockUpstreamResponses.push({
      body: {
        id: 'test-456',
        content: [{ type: 'text', text: 'Hello from Claude' }],
        usage: { input_tokens: 10, output_tokens: 5 }
      }
    });

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { anthropic: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, mockDeps());

    const res = await makeRequest(
      gatewayHandle.port,
      '/anthropic/v1/messages',
      { model: 'claude-3-5-sonnet-20241022', messages: [{ role: 'user', content: 'Hi' }] },
      { 'x-api-key': 'test-key', 'anthropic-version': '2023-06-01' }
    );

    expect(res.status).toBe(200);
    expect(res.body.content[0].text).toBe('Hello from Claude');
  });

  it('should block request with blocked input', async () => {
    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: { port: 0 }
    };

    const deps = mockDeps({
      scanText: (_config, text, _ctx) => {
        if (text.includes('SECRET')) {
          return {
            action: 'block',
            text: '',
            findings: [{ kind: 'secret', rule: 'test-secret', action: 'block', control: 'AR-GOV-04' }]
          };
        }
        return { action: 'allow', text, findings: [] };
      }
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'My SECRET is here' }] }
    );

    expect(res.status).toBe(403);
    expect(res.body.error.type).toBe('archrig_blocked');
    expect(res.body.error.controls).toContain('AR-GOV-04');
  });

  it('should redact input text', async () => {
    mockUpstreamResponses.push({
      body: {
        choices: [{ message: { role: 'assistant', content: 'OK' }, finish_reason: 'stop' }]
      }
    });

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    const deps = mockDeps({
      scanText: (_config, text, _ctx) => {
        if (text.includes('ssn:')) {
          return {
            action: 'redact',
            text: text.replace(/ssn:\d+/, 'ssn:[REDACTED]'),
            findings: [{ kind: 'pii', rule: 'ssn', action: 'redact', control: 'AR-GOV-04' }]
          };
        }
        return { action: 'allow', text, findings: [] };
      }
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'My ssn:123456789' }] }
    );

    expect(res.status).toBe(200);
  });

  it('should redact output text', async () => {
    mockUpstreamResponses.push({
      body: {
        choices: [{ message: { role: 'assistant', content: 'Your API key is abc123' }, finish_reason: 'stop' }]
      }
    });

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    const deps = mockDeps({
      scanText: (_config, text, ctx) => {
        if (ctx.direction === 'output' && text.includes('API key')) {
          return {
            action: 'redact',
            text: text.replace(/abc123/, '[REDACTED]'),
            findings: [{ kind: 'secret', rule: 'api-key', action: 'redact', control: 'AR-GOV-04' }]
          };
        }
        return { action: 'allow', text, findings: [] };
      }
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Tell me' }] }
    );

    expect(res.status).toBe(200);
    expect(res.body.choices[0].message.content).toContain('[REDACTED]');
    expect(res.body.choices[0].message.content).not.toContain('abc123');
  });

  it('should block tool calls', async () => {
    mockUpstreamResponses.push({
      body: {
        choices: [{
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'delete_file', arguments: '{"path":"/important"}' } }]
          },
          finish_reason: 'tool_calls'
        }]
      }
    });

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    const deps = mockDeps({
      evaluateToolCall: (_config, call) => {
        if (call.tool === 'delete_file') {
          return { action: 'block', reasons: ['Deletion requires approval'], controls: ['AR-DEF-05'] };
        }
        return { action: 'allow', reasons: [], controls: [] };
      }
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Delete the file' }] }
    );

    expect(res.status).toBe(200);
    expect(res.body.choices[0].message.content).toContain('blocked by ArchRig');
    expect(res.body.choices[0].message.tool_calls).toBeUndefined();
    expect(res.body.choices[0].finish_reason).toBe('stop');
  });

  it('should request approval for tool calls', async () => {
    mockUpstreamResponses.push({
      body: {
        choices: [{
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'make_payment', arguments: '{"amount":1000}' } }]
          },
          finish_reason: 'tool_calls'
        }]
      }
    });

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    const deps = mockDeps({
      evaluateToolCall: (_config, call) => {
        if (call.tool === 'make_payment') {
          return { action: 'approve', reasons: ['Payment requires approval'], controls: ['AR-DEF-05'], approvalAction: 'payment' };
        }
        return { action: 'allow', reasons: [], controls: [] };
      },
      requestApproval: (_root, req) => ({
        id: 'approval-123',
        ...req,
        status: 'pending' as const,
        createdAt: new Date().toISOString(),
        approvers: [],
        minApprovers: 1
      })
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Pay $1000' }] }
    );

    expect(res.status).toBe(200);
    expect(res.body.choices[0].message.content).toContain('requires approval');
    expect(res.body.choices[0].message.content).toContain('approval-123');
  });

  it('should allow approved tool calls', async () => {
    mockUpstreamResponses.push({
      body: {
        content: [{
          type: 'tool_use',
          id: 'toolu_1',
          name: 'deploy',
          input: { env: 'production' }
        }]
      }
    });

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { anthropic: `http://127.0.0.1:${mockUpstreamPort}` }
      }
    };

    const deps = mockDeps({
      evaluateToolCall: (_config, call) => {
        if (call.tool === 'deploy') {
          return { action: 'approve', reasons: ['Deploy needs approval'], controls: ['AR-DEF-05'], approvalAction: 'deploy' };
        }
        return { action: 'allow', reasons: [], controls: [] };
      },
      findApproved: () => ({
        id: 'approval-456',
        agent: 'test-agent',
        tool: 'deploy',
        argsHash: 'hash123',
        status: 'approved' as const,
        createdAt: new Date().toISOString(),
        approvers: ['human'],
        minApprovers: 1,
        summary: 'deploy'
      })
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeRequest(
      gatewayHandle.port,
      '/anthropic/v1/messages',
      { model: 'claude-3-5-sonnet-20241022', messages: [{ role: 'user', content: 'Deploy' }] },
      { 'x-api-key': 'test-key', 'anthropic-version': '2023-06-01' }
    );

    expect(res.status).toBe(200);
    expect(res.body.content[0].type).toBe('tool_use');
    expect(res.body.content[0].name).toBe('deploy');
  });

  it('should reject request without token when identity required', async () => {
    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: { port: 0 },
      identity: { required: true }
    };

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, mockDeps());

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Hi' }] }
    );

    expect(res.status).toBe(401);
    expect(res.body.error.message).toContain('token');
  });

  it('should reject request with invalid token', async () => {
    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: { port: 0 },
      identity: { required: true }
    };

    const deps = mockDeps({
      verifyToken: () => ({ valid: false, error: 'Invalid signature' })
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Hi' }] },
      { 'x-archrig-agent-token': 'bad-token' }
    );

    expect(res.status).toBe(401);
  });

  it('should accept valid token when identity required', async () => {
    mockUpstreamResponses.push({
      body: {
        choices: [{ message: { role: 'assistant', content: 'OK' }, finish_reason: 'stop' }]
      }
    });

    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: {
        port: 0,
        upstreams: { openai: `http://127.0.0.1:${mockUpstreamPort}` }
      },
      identity: { required: true }
    };

    const deps = mockDeps({
      verifyToken: () => ({
        valid: true,
        claims: { agent: 'test-agent', scopes: [], iat: Date.now(), exp: Date.now() + 3600, jti: 'test' }
      })
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Hi' }] },
      { 'x-archrig-agent-token': 'valid-token' }
    );

    expect(res.status).toBe(200);
  });

  it('should stop killed agent', async () => {
    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: { port: 0 }
    };

    const deps = mockDeps({
      isKilled: () => ({ killed: true, scope: 'test-agent', reason: 'Manual stop' })
    });

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, deps);

    const res = await makeRequest(
      gatewayHandle.port,
      '/openai/v1/chat/completions',
      { model: 'gpt-4', messages: [{ role: 'user', content: 'Hi' }] }
    );

    expect(res.status).toBe(503);
    expect(res.body.error.message).toContain('stopped');
  });

  it('should handle body size limits', async () => {
    const config: MergedConfig = {
      org: { name: 'test' },
      gateway: { port: 0 }
    };

    gatewayHandle = await startGateway({ root: testRoot, config, port: 0 }, mockDeps());

    // Create a body over 10 MB
    const largeContent = 'x'.repeat(11 * 1024 * 1024);

    try {
      const res = await makeRequest(
        gatewayHandle.port,
        '/openai/v1/chat/completions',
        { model: 'gpt-4', messages: [{ role: 'user', content: largeContent }] }
      );

      expect(res.status).toBe(413);
    } catch (err: any) {
      // EPIPE is expected when server closes connection early
      expect(err.code).toBe('EPIPE');
    }
  });
});

function mockDeps(overrides: Partial<GatewayDeps> = {}): GatewayDeps {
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
