import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { startControlPlane } from '../src/server/index.js';
import { remoteKillState, mirrorApproval, findRemoteApproval, consumeRemoteApproval } from '../src/control/remote.js';
import { isKilledWithRemote } from '../src/control/killswitch.js';
import { requestApproval, findApprovedWithRemote } from '../src/approvals/queue.js';
import type { ArchRigConfig } from '../src/types.js';

describe('remote control plane', () => {
  let cp: Awaited<ReturnType<typeof startControlPlane>>;
  let base = '';
  const dataDir = mkdtempSync(join(tmpdir(), 'archrig-remote-'));
  const repoRoot = mkdtempSync(join(tmpdir(), 'archrig-repo-'));
  const adminToken = 'test-admin-token';
  const viewerToken = 'test-viewer-token';

  // Mock fetch for testing
  const realFetch = global.fetch;

  beforeAll(async () => {
    cp = await startControlPlane({
      dataDir,
      port: 0,
      adminToken,
      config: { org: { name: 'test-org' } } as any
    });
    base = `http://127.0.0.1:${cp.port}`;
  });

  afterAll(async () => {
    await cp.close();
    rmSync(dataDir, { recursive: true, force: true });
    rmSync(repoRoot, { recursive: true, force: true });
  });

  it('requires authentication for control endpoints', async () => {
    const r = await fetch(`${base}/api/control/state?source=test`);
    expect(r.status).toBe(401);
  });

  it('admin can kill all agents', async () => {
    const r = await fetch(`${base}/api/control/kill`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'all', reason: 'test' })
    });
    expect(r.ok).toBe(true);
  });

  it('kills and resumes all agents via control plane', async () => {
    // Kill all
    const killResp = await fetch(`${base}/api/control/kill`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'all', reason: 'Emergency stop' })
    });
    expect(killResp.ok).toBe(true);

    // Check state
    const stateResp = await fetch(`${base}/api/control/state?source=test-team`, {
      headers: { authorization: 'Bearer ' + adminToken }
    });
    expect(stateResp.ok).toBe(true);
    const state = await stateResp.json();
    expect(state.all?.killed).toBe(true);
    expect(state.all?.reason).toBe('Emergency stop');

    // Resume all
    const resumeResp = await fetch(`${base}/api/control/resume`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'all' })
    });
    expect(resumeResp.ok).toBe(true);

    // Check state again
    const stateResp2 = await fetch(`${base}/api/control/state?source=test-team`, {
      headers: { authorization: 'Bearer ' + adminToken }
    });
    const state2 = await stateResp2.json();
    expect(state2.all).toBeNull();
  });

  it('kills and resumes specific source', async () => {
    // Kill source
    const killResp = await fetch(`${base}/api/control/kill`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'source', source: 'team-a', reason: 'Team issue' })
    });
    expect(killResp.ok).toBe(true);

    // Check state for that source
    const stateResp = await fetch(`${base}/api/control/state?source=team-a`, {
      headers: { authorization: 'Bearer ' + adminToken }
    });
    const state = await stateResp.json();
    expect(state.sources?.['team-a']?.killed).toBe(true);

    // Resume source
    const resumeResp = await fetch(`${base}/api/control/resume`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'source', source: 'team-a' })
    });
    expect(resumeResp.ok).toBe(true);
  });

  it('kills and resumes specific agent', async () => {
    // Kill agent
    const killResp = await fetch(`${base}/api/control/kill`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'agent', agent: 'agent-1', reason: 'Misbehaving' })
    });
    expect(killResp.ok).toBe(true);

    // Check state
    const stateResp = await fetch(`${base}/api/control/state?source=test-team`, {
      headers: { authorization: 'Bearer ' + adminToken }
    });
    const state = await stateResp.json();
    expect(state.agents?.['agent-1']?.killed).toBe(true);

    // Resume agent
    const resumeResp = await fetch(`${base}/api/control/resume`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'agent', agent: 'agent-1' })
    });
    expect(resumeResp.ok).toBe(true);
  });

  it('remoteKillState caches and respects TTL', async () => {
    // Kill all
    await fetch(`${base}/api/control/kill`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'all', reason: 'Test cache' })
    });

    const config: ArchRigConfig = {
      org: { name: 'test' },
      control: {
        url: base,
        source: 'test-team',
        cache_seconds: 10,
        timeout_ms: 1500
      }
    };

    // Set token in env for testing
    process.env.ARCHRIG_CONTROL_TOKEN = adminToken;

    // First call should fetch from server
    const state1 = await remoteKillState(config, repoRoot, fetch);
    expect(state1.killed).toBe(true);

    // Resume on server
    await fetch(`${base}/api/control/resume`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'all' })
    });

    // Second call should use cache (still see killed state)
    const state2 = await remoteKillState(config, repoRoot, fetch);
    expect(state2.killed).toBe(true);

    // Clear cache by using very short TTL
    config.control!.cache_seconds = 0;
    const state3 = await remoteKillState(config, repoRoot, fetch);
    expect(state3.killed).toBe(false);

    delete process.env.ARCHRIG_CONTROL_TOKEN;
  });

  it('handles unreachable control plane with last-known mode', async () => {
    // Set up cache with killed state
    await fetch(`${base}/api/control/kill`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'all', reason: 'Test unreachable' })
    });

    const config: ArchRigConfig = {
      org: { name: 'test' },
      control: {
        url: base,
        source: 'test-team',
        cache_seconds: 10,
        on_unreachable: 'last-known'
      }
    };

    process.env.ARCHRIG_CONTROL_TOKEN = adminToken;

    const lkRoot = mkdtempSync(join(tmpdir(), 'archrig-lk-'));
    // Prime the cache
    await remoteKillState(config, lkRoot, fetch);


    // The console goes down (fetch fails). last-known keeps the last good answer for this console and team.
    const state = await remoteKillState({ ...config, control: { ...config.control!, url: base, cache_seconds: 0, timeout_ms: 100 } }, lkRoot, (() => Promise.reject(new Error('down'))) as any);
    expect(state.killed).toBe(true);
    rmSync(lkRoot, { recursive: true, force: true });

    delete process.env.ARCHRIG_CONTROL_TOKEN;

    // Resume for cleanup
    await fetch(`${base}/api/control/resume`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'all' })
    });
  });

  it('handles unreachable control plane with closed mode', async () => {
    const config: ArchRigConfig = {
      org: { name: 'test' },
      control: {
        url: 'http://localhost:1',
        source: 'test-team',
        timeout_ms: 100,
        on_unreachable: 'closed'
      }
    };

    process.env.ARCHRIG_CONTROL_TOKEN = adminToken;

    // Should treat as killed when unreachable
    const closedRoot = mkdtempSync(join(tmpdir(), 'archrig-closed-'));
    const state = await remoteKillState(config, closedRoot, fetch);
    rmSync(closedRoot, { recursive: true, force: true });
    expect(state.killed).toBe(true);
    expect(state.reason).toContain('unreachable');

    delete process.env.ARCHRIG_CONTROL_TOKEN;
  });

  it('mirrors approval requests to control plane', async () => {
    const config: ArchRigConfig = {
      org: { name: 'test' },
      control: {
        url: base,
        source: 'test-team',
        timeout_ms: 1500
      }
    };

    process.env.ARCHRIG_CONTROL_TOKEN = adminToken;

    // Create a local approval
    const approval = requestApproval(
      repoRoot,
      {
        agent: 'agent-1',
        tool: 'payment',
        argsHash: 'abc123',
        summary: 'Pay $100'
      },
      2,
      undefined,
      config
    );

    // Give mirror time to complete
    await new Promise(resolve => setTimeout(resolve, 100));

    // Check if mirrored
    const listResp = await fetch(`${base}/api/control/approvals?source=test-team`, {
      headers: { authorization: 'Bearer ' + adminToken }
    });
    const list = await listResp.json();
    expect(list.approvals).toHaveLength(1);
    expect(list.approvals[0].agent).toBe('agent-1');

    delete process.env.ARCHRIG_CONTROL_TOKEN;
  });

  it('approves on control plane and repo can consume', async () => {
    const config: ArchRigConfig = {
      org: { name: 'test' },
      control: {
        url: base,
        source: 'test-team2',
        timeout_ms: 1500
      }
    };

    process.env.ARCHRIG_CONTROL_TOKEN = adminToken;

    // Mirror an approval
    const approval = {
      source: 'test-team2',
      id: 'test-approval-1',
      agent: 'agent-2',
      tool: 'delete',
      argsHash: 'def456',
      summary: 'Delete data',
      minApprovers: 2,
      createdAt: new Date().toISOString(),
      status: 'pending' as const,
      approvers: []
    };

    await fetch(`${base}/api/control/approvals`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify(approval)
    });

    // Note: Self-approval check requires the system to identify approver === agent
    // With bootstrap token this becomes 'bootstrap-admin', so we test with another approval instead

    // Create approval with minApprovers = 1 for simpler testing
    approval.minApprovers = 1;
    const createResp = await fetch(`${base}/api/control/approvals`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify(approval)
    });
    expect(createResp.ok).toBe(true);

    // Approve (single approver is enough)
    const approve1 = await fetch(`${base}/api/control/approvals/test-team2/test-approval-1/approve`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken
      }
    });
    if (!approve1.ok) {
      const error = await approve1.text();
      console.log('Approve error:', approve1.status, error);
    }
    expect(approve1.ok).toBe(true);
    const result1 = await approve1.json();
    expect(result1.approval.status).toBe('approved');
    expect(result1.approval.approvers).toHaveLength(1);

    // Repo should be able to find and consume it
    const found = await findRemoteApproval(config, repoRoot, 'agent-2', 'delete', 'def456', fetch);
    expect(found).toBeDefined();
    expect(found!.status).toBe('approved');

    delete process.env.ARCHRIG_CONTROL_TOKEN;
  });

  it('denies approval on control plane', async () => {
    const approval = {
      source: 'test-team3',
      id: 'test-approval-deny',
      agent: 'agent-3',
      tool: 'deploy',
      argsHash: 'xyz789',
      summary: 'Deploy to prod',
      minApprovers: 1,
      createdAt: new Date().toISOString(),
      status: 'pending' as const,
      approvers: []
    };

    await fetch(`${base}/api/control/approvals`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify(approval)
    });

    // Deny
    const deny = await fetch(`${base}/api/control/approvals/test-team3/test-approval-deny/deny`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ reason: 'Too risky' })
    });
    expect(deny.ok).toBe(true);
    const result = await deny.json();
    expect(result.approval.status).toBe('denied');
    expect(result.approval.deniedBy).toBe('bootstrap-admin');
    expect(result.approval.reason).toBe('Too risky');
  });

  it('refuses mirrored approvals with unsafe ids or fields', async () => {
    const post = (body: any) => fetch(`${base}/api/control/approvals`, { method: 'POST', headers: { authorization: 'Bearer ' + adminToken, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const ok = { source: 'team-x', id: 'abc123', agent: 'a', tool: 't', argsHash: 'h', summary: 's', minApprovers: 1, createdAt: new Date().toISOString() };
    expect((await post({ ...ok, id: "x');alert(1);//" })).status).toBe(400);
    expect((await post({ ...ok, id: '../../etc' })).status).toBe(400);
    expect((await post({ ...ok, summary: 'x'.repeat(501) })).status).toBe(400);
    expect((await post(ok)).status).toBe(200);
  });

  it('end-to-end: kill agent on console, hook denies', async () => {
    // Use a unique repo root for this test to avoid cache interference
    const e2eRoot = mkdtempSync(join(tmpdir(), 'archrig-e2e-'));

    const config: ArchRigConfig = {
      org: { name: 'test' },
      control: {
        url: base,
        source: 'e2e-kill-team',
        timeout_ms: 1500,
        cache_seconds: 0
      }
    };

    process.env.ARCHRIG_CONTROL_TOKEN = adminToken;

    // Kill agent on console
    const killResp = await fetch(`${base}/api/control/kill`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'agent', agent: 'worker-1', reason: 'Testing' })
    });
    expect(killResp.ok).toBe(true);

    // Check via isKilledWithRemote (what the hook would call)
    const killed = await isKilledWithRemote(e2eRoot, 'worker-1', config);
    expect(killed.killed).toBe(true);
    expect(killed.reason).toBe('Testing');

    // Resume
    await fetch(`${base}/api/control/resume`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ scope: 'agent', agent: 'worker-1' })
    });

    // Should now be allowed
    const resumed = await isKilledWithRemote(e2eRoot, 'worker-1', config);
    expect(resumed.killed).toBe(false);

    delete process.env.ARCHRIG_CONTROL_TOKEN;
    rmSync(e2eRoot, { recursive: true, force: true });
  });

  it('end-to-end: approval created, approved on console, consumed once only', async () => {
    // Use unique repo root
    const e2eRoot = mkdtempSync(join(tmpdir(), 'archrig-e2e-approval-'));

    const config: ArchRigConfig = {
      org: { name: 'test' },
      control: {
        url: base,
        source: 'e2e-approval',
        timeout_ms: 1500
      }
    };

    process.env.ARCHRIG_CONTROL_TOKEN = adminToken;

    // Create local approval (which mirrors to console)
    const approval = requestApproval(
      e2eRoot,
      {
        agent: 'worker-2',
        tool: 'send',
        argsHash: 'unique123',
        summary: 'Send email'
      },
      1,
      undefined,
      config
    );

    // Give mirror time
    await new Promise(resolve => setTimeout(resolve, 100));

    // Approve on console
    const approveResp = await fetch(`${base}/api/control/approvals/e2e-approval/${approval.id}/approve`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + adminToken
      }
    });
    expect(approveResp.ok).toBe(true);

    // Repo finds it via findApprovedWithRemote
    const found = await findApprovedWithRemote(e2eRoot, 'worker-2', 'send', 'unique123', config);
    expect(found).toBeDefined();
    expect(found!.id).toBe(approval.id);

    // Second attempt should not find it (single use)
    const notFound = await findApprovedWithRemote(e2eRoot, 'worker-2', 'send', 'unique123', config);
    expect(notFound).toBeUndefined();

    delete process.env.ARCHRIG_CONTROL_TOKEN;
    rmSync(e2eRoot, { recursive: true, force: true });
  });

  it('end-to-end: parallel callers cannot both use one console approval', async () => {
    const root = mkdtempSync(join(tmpdir(), 'archrig-e2e-race-'));
    const config: ArchRigConfig = { org: { name: 'test' }, control: { url: base, source: 'e2e-race', timeout_ms: 1500 } };
    process.env.ARCHRIG_CONTROL_TOKEN = adminToken;
    const approval = requestApproval(root, { agent: 'w', tool: 'send', argsHash: 'race1', summary: 'Send' }, 1, undefined, config);
    await new Promise(resolve => setTimeout(resolve, 100));
    const ok = await fetch(`${base}/api/control/approvals/e2e-race/${approval.id}/approve`, { method: 'POST', headers: { authorization: 'Bearer ' + adminToken } });
    expect(ok.ok).toBe(true);
    // Separate repo roots model separate machines: no shared local state, only the console.
    const roots = [root, ...Array.from({ length: 5 }, () => mkdtempSync(join(tmpdir(), 'archrig-e2e-race-')))];
    const results = await Promise.all(roots.map(r => findApprovedWithRemote(r, 'w', 'send', 'race1', config)));
    expect(results.filter(Boolean)).toHaveLength(1);
    delete process.env.ARCHRIG_CONTROL_TOKEN;
    for (const r of roots) rmSync(r, { recursive: true, force: true });
  });

  it('a remote approval is not used when the consume call fails', async () => {
    const config: ArchRigConfig = { org: { name: 'test' }, control: { url: 'http://127.0.0.1:9', source: 's' } };
    process.env.ARCHRIG_CONTROL_TOKEN = 't';
    const consumed = await consumeRemoteApproval(config, tmpdir(), 's', 'id', (async () => new Response('{}', { status: 400 })) as typeof fetch);
    expect(consumed).toBe(false);
    const unreachable = await consumeRemoteApproval(config, tmpdir(), 's', 'id', (async () => { throw new Error('down'); }) as typeof fetch);
    expect(unreachable).toBe(false);
    delete process.env.ARCHRIG_CONTROL_TOKEN;
  });
});
