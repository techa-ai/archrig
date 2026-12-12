import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { createServer, Server } from 'http';
import { createDashboardHandler } from '../src/dashboard/index.js';
import { AuditLedger } from '../src/ledger/index.js';
import { requestApproval } from '../src/approvals/queue.js';
import { kill, resume } from '../src/control/killswitch.js';
import { EVENTS, ledgerPath } from '../src/runtime/contracts.js';
import type { Principal, Authenticate } from '../src/runtime/contracts.js';

describe('Dashboard', () => {
  let root: string;
  let server: Server;
  let port: number;
  let baseUrl: string;
  let adminToken: string;
  let viewerToken: string;

  const principals: Record<string, Principal> = {
    admin: { subject: 'admin', roles: ['admin', 'approver', 'viewer'], via: 'local' },
    approver: { subject: 'approver', roles: ['approver', 'viewer'], via: 'local' },
    viewer: { subject: 'viewer', roles: ['viewer'], via: 'local' }
  };

  const authenticate: Authenticate = async (req) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return null;
    }

    const token = authHeader.slice(7);
    return principals[token] || null;
  };

  beforeEach(async () => {
    root = mkdtempSync(join(tmpdir(), 'archrig-dashboard-test-'));

    // Create a basic config
    writeFileSync(join(root, 'archrig.yaml'), 'org:\n  name: Test\n');

    // Create handler
    const handler = createDashboardHandler({ root, authenticate });

    // Start server on random port
    server = createServer(async (req, res) => {
      await handler(req, res);
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          port = addr.port;
          baseUrl = `http://127.0.0.1:${port}`;
        }
        resolve();
      });
    });

    adminToken = 'admin';
    viewerToken = 'viewer';
  });

  afterEach(() => {
    if (server) {
      server.close();
    }
    if (root) {
      rmSync(root, { recursive: true, force: true });
    }
  });

  async function fetchJson(path: string, options: RequestInit = {}) {
    const response = await fetch(baseUrl + path, options);
    const data = await response.json();
    return { status: response.status, data };
  }

  it('returns 401 for unauthenticated requests', async () => {
    const { status } = await fetchJson('/dashboard/api/summary');
    expect(status).toBe(401);
  });

  it('returns 403 when viewer tries to approve', async () => {
    // Create an approval
    const ledger = new AuditLedger(ledgerPath(root));
    ledger.append(EVENTS.toolDecision, { agent: 'test', tool: 'Bash', action: 'approve' });

    const approval = requestApproval(root, {
      agent: 'test-agent',
      tool: 'Bash',
      argsHash: 'abc123',
      summary: 'Test approval'
    });

    const { status } = await fetchJson(`/dashboard/api/approvals/${approval.id}/approve`, {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer ' + viewerToken,
        'x-archrig-csrf': 'wrong-token'
      }
    });

    expect(status).toBe(403);
  });

  it('rejects POST requests without CSRF token', async () => {
    const ledger = new AuditLedger(ledgerPath(root));
    ledger.append(EVENTS.toolDecision, { agent: 'test', tool: 'Bash', action: 'approve' });

    const approval = requestApproval(root, {
      agent: 'test-agent',
      tool: 'Bash',
      argsHash: 'abc123',
      summary: 'Test approval'
    });

    const { status } = await fetchJson(`/dashboard/api/approvals/${approval.id}/approve`, {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer admin'
      }
    });

    expect(status).toBe(403);
    expect(status).toBe(403);
  });

  it('returns summary with stats, ledger, approvals, and events', async () => {
    // Seed some data
    const ledger = new AuditLedger(ledgerPath(root));
    ledger.append(EVENTS.toolDecision, { agent: 'agent1', tool: 'Bash', action: 'allow', controls: ['AR-EXE-01'] });
    ledger.append(EVENTS.claimVerified, { agent: 'agent1', claim: 'test' });
    ledger.append(EVENTS.claimBlocked, { agent: 'agent1', claim: 'bad' });

    requestApproval(root, {
      agent: 'agent1',
      tool: 'Write',
      argsHash: 'xyz789',
      summary: 'Write to file'
    });

    const { status, data } = await fetchJson('/dashboard/api/summary', {
      headers: { 'Authorization': 'Bearer ' + adminToken }
    });

    expect(status).toBe(200);
    expect(data.stats).toBeDefined();
    expect(data.stats.events).toBeDefined();
    expect(data.ledger).toBeDefined();
    expect(data.ledger.valid).toBe(true);
    expect(data.approvals).toHaveLength(1);
    expect(data.approvals[0].tool).toBe('Write');
    expect(data.events).toBeDefined();
    expect(data.events.length).toBeGreaterThan(0);
  });

  it('allows approver to approve a request', async () => {
    const ledger = new AuditLedger(ledgerPath(root));
    ledger.append(EVENTS.toolDecision, { agent: 'test', tool: 'Bash', action: 'approve' });

    const approval = requestApproval(root, {
      agent: 'agent-x',
      tool: 'Edit',
      argsHash: 'def456',
      summary: 'Edit config'
    });

    // First get CSRF token from HTML page
    const htmlResponse = await fetch(`${baseUrl}/dashboard`, {
      headers: { 'Authorization': 'Bearer admin' }
    });
    const html = await htmlResponse.text();
    const csrfMatch = html.match(/name="csrf-token" content="([^"]+)"/);
    const csrfToken = csrfMatch ? csrfMatch[1] : '';

    const { status, data } = await fetchJson(`/dashboard/api/approvals/${approval.id}/approve`, {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer admin',
        'x-archrig-csrf': csrfToken
      }
    });

    expect(status).toBe(200);
    expect(data.record.status).toBe('approved');
    expect(data.record.approvers).toContain('admin');
  });

  it('allows approver to deny a request', async () => {
    const ledger = new AuditLedger(ledgerPath(root));
    ledger.append(EVENTS.toolDecision, { agent: 'test', tool: 'Bash', action: 'approve' });

    const approval = requestApproval(root, {
      agent: 'agent-y',
      tool: 'Bash',
      argsHash: 'ghi789',
      summary: 'Run command'
    });

    // Get CSRF token
    const htmlResponse = await fetch(`${baseUrl}/dashboard`, {
      headers: { 'Authorization': 'Bearer admin' }
    });
    const html = await htmlResponse.text();
    const csrfMatch = html.match(/name="csrf-token" content="([^"]+)"/);
    const csrfToken = csrfMatch ? csrfMatch[1] : '';

    const { status, data } = await fetchJson(`/dashboard/api/approvals/${approval.id}/deny`, {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer admin',
        'x-archrig-csrf': csrfToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ reason: 'Too risky' })
    });

    expect(status).toBe(200);
    expect(data.record.status).toBe('denied');
    expect(data.record.deniedBy).toBe('admin');
    expect(data.record.reason).toBe('Too risky');
  });

  it('allows admin to kill and resume agents', async () => {
    const ledger = new AuditLedger(ledgerPath(root));
    ledger.append(EVENTS.toolDecision, { agent: 'worker1', tool: 'Bash', action: 'allow', controls: [] });

    // Get CSRF token
    const htmlResponse = await fetch(`${baseUrl}/dashboard`, {
      headers: { 'Authorization': 'Bearer admin' }
    });
    const html = await htmlResponse.text();
    const csrfMatch = html.match(/name="csrf-token" content="([^"]+)"/);
    const csrfToken = csrfMatch ? csrfMatch[1] : '';

    // Kill specific agent
    const killResponse = await fetchJson('/dashboard/api/kill', {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer admin',
        'x-archrig-csrf': csrfToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ agent: 'worker1', reason: 'Test kill' })
    });

    expect(killResponse.status).toBe(200);
    expect(killResponse.data.state.killed).toBe(true);
    expect(killResponse.data.state.scope).toBe('worker1');

    // Resume the agent
    const resumeResponse = await fetchJson('/dashboard/api/resume', {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer admin',
        'x-archrig-csrf': csrfToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ agent: 'worker1' })
    });

    expect(resumeResponse.status).toBe(200);
  });

  it('serves HTML page without external URLs', async () => {
    const response = await fetch(`${baseUrl}/dashboard`, {
      headers: { 'Authorization': 'Bearer admin' }
    });

    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('text/html');

    const html = await response.text();

    // Check no external resources
    expect(html).not.toMatch(/https?:\/\//);
    expect(html).not.toMatch(/<link[^>]+href="http/);
    expect(html).not.toMatch(/<script[^>]+src="http/);

    // Check CSRF token is present
    expect(html).toContain('name="csrf-token"');

    // Check key sections are present
    expect(html).toContain('ArchRig Dashboard');
    expect(html).toContain('Pending approvals');
    expect(html).toContain('Agents');
    expect(html).toContain('Recent events');
    // No inline event handlers: buttons carry data attributes and one listener handles them.
    expect(html).not.toMatch(/onclick=/);
  });
});
