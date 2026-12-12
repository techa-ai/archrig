// OWNER: worker L
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, mkdirSync, writeFileSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { createServer, type Server } from 'http';
import { createCentralLedgerHandler, pushLedger } from '../src/ledger/central.js';
import { AuditLedger } from '../src/ledger/index.js';
import type { Principal } from '../src/runtime/contracts.js';
import type { LedgerEntry } from '../src/types.js';
import { createHash } from 'crypto';

describe('Central Ledger', () => {
  let tmpDir: string;
  let dataDir: string;
  let server: Server;
  let serverUrl: string;
  let adminToken: string;

  beforeEach(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'archrig-test-'));
    dataDir = join(tmpDir, 'central-data');
    mkdirSync(dataDir, { recursive: true });

    adminToken = 'test-admin-token';

    const authenticate = async (req: { headers: Record<string, string | string[] | undefined> }): Promise<Principal | null> => {
      const auth = req.headers.authorization;
      if (!auth || typeof auth !== 'string') return null;

      const token = auth.replace(/^Bearer\s+/i, '');
      if (token === adminToken) {
        return {
          subject: 'test-admin',
          roles: ['admin', 'agent', 'viewer'],
          via: 'local'
        };
      }
      if (token === 'viewer-token') {
        return {
          subject: 'test-viewer',
          roles: ['viewer'],
          via: 'local'
        };
      }

      return null;
    };

    const handler = createCentralLedgerHandler({ dataDir, authenticate });

    server = createServer(async (req, res) => {
      await handler(req, res);
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        const port = typeof addr === 'object' && addr ? addr.port : 0;
        serverUrl = `http://127.0.0.1:${port}`;
        resolve();
      });
    });
  });

  afterEach(() => {
    server?.close();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('accepts contiguous push', async () => {
    const entries: LedgerEntry[] = [
      {
        timestamp: '2024-01-01T00:00:00.000Z',
        event: 'test_event',
        data: { foo: 'bar' },
        previousHash: '',
        hash: ''
      }
    ];

    // Calculate hash
    const entryContent = JSON.stringify({
      timestamp: entries[0].timestamp,
      event: entries[0].event,
      data: entries[0].data,
      previousHash: entries[0].previousHash
    });
    entries[0].hash = createHash('sha256').update(entryContent).digest('hex');

    const resp = await fetch(`${serverUrl}/api/ledger/test-source/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries })
    });

    expect(resp.status).toBe(200);
    const data = await resp.json() as { accepted: number; count: number };
    expect(data.accepted).toBe(1);
    expect(data.count).toBe(1);

    // Verify stored
    const statePath = join(dataDir, 'test-source', 'state.json');
    const state = JSON.parse(readFileSync(statePath, 'utf-8')) as { count: number; headHash: string };
    expect(state.count).toBe(1);
    expect(state.headHash).toBe(entries[0].hash);
  });

  it('rejects gap with 409', async () => {
    const entries: LedgerEntry[] = [
      {
        timestamp: '2024-01-01T00:00:00.000Z',
        event: 'test_event',
        data: { foo: 'bar' },
        previousHash: '',
        hash: ''
      }
    ];

    const entryContent = JSON.stringify({
      timestamp: entries[0].timestamp,
      event: entries[0].event,
      data: entries[0].data,
      previousHash: entries[0].previousHash
    });
    entries[0].hash = createHash('sha256').update(entryContent).digest('hex');

    // Try to push from index 5 when there are 0 entries
    const resp = await fetch(`${serverUrl}/api/ledger/test-source/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 5, entries })
    });

    expect(resp.status).toBe(409);
    const data = await resp.json() as { error: string; stored: { count: number; headHash: string } };
    expect(data.error).toContain('contiguous');
    expect(data.stored.count).toBe(0);
  });

  it('detects and stores fork alert', async () => {
    // Push first entry
    const entry1: LedgerEntry = {
      timestamp: '2024-01-01T00:00:00.000Z',
      event: 'test_event',
      data: { foo: 'bar' },
      previousHash: '',
      hash: ''
    };
    entry1.hash = createHash('sha256').update(JSON.stringify({
      timestamp: entry1.timestamp,
      event: entry1.event,
      data: entry1.data,
      previousHash: entry1.previousHash
    })).digest('hex');

    await fetch(`${serverUrl}/api/ledger/test-source/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries: [entry1] })
    });

    // Try to push a second entry with wrong previous hash (fork)
    const entry2: LedgerEntry = {
      timestamp: '2024-01-01T00:01:00.000Z',
      event: 'test_event',
      data: { foo: 'baz' },
      previousHash: 'wrong-hash',
      hash: ''
    };
    entry2.hash = createHash('sha256').update(JSON.stringify({
      timestamp: entry2.timestamp,
      event: entry2.event,
      data: entry2.data,
      previousHash: entry2.previousHash
    })).digest('hex');

    const resp = await fetch(`${serverUrl}/api/ledger/test-source/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 1, entries: [entry2] })
    });

    expect(resp.status).toBe(409);
    const data = await resp.json() as { error: string; alert: unknown };
    expect(data.error).toContain('Fork');
    expect(data.alert).toBeDefined();

    // Verify alert stored
    const alertsPath = join(dataDir, 'fork-alerts.jsonl');
    const alerts = readFileSync(alertsPath, 'utf-8').split('\n').filter(l => l.trim());
    expect(alerts.length).toBe(1);
  });

  it('rejects tampered entry hash', async () => {
    const entry: LedgerEntry = {
      timestamp: '2024-01-01T00:00:00.000Z',
      event: 'test_event',
      data: { foo: 'bar' },
      previousHash: '',
      hash: 'tampered-hash'
    };

    const resp = await fetch(`${serverUrl}/api/ledger/test-source/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries: [entry] })
    });

    expect(resp.status).toBe(400);
    const data = await resp.json() as { error: string };
    expect(data.error).toContain('hash');
  });

  it('keeps two sources separate', async () => {
    // Push to source1
    const entry1: LedgerEntry = {
      timestamp: '2024-01-01T00:00:00.000Z',
      event: 'test_event',
      data: { source: 'one' },
      previousHash: '',
      hash: ''
    };
    entry1.hash = createHash('sha256').update(JSON.stringify({
      timestamp: entry1.timestamp,
      event: entry1.event,
      data: entry1.data,
      previousHash: entry1.previousHash
    })).digest('hex');

    await fetch(`${serverUrl}/api/ledger/source1/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries: [entry1] })
    });

    // Push to source2
    const entry2: LedgerEntry = {
      timestamp: '2024-01-01T00:00:00.000Z',
      event: 'test_event',
      data: { source: 'two' },
      previousHash: '',
      hash: ''
    };
    entry2.hash = createHash('sha256').update(JSON.stringify({
      timestamp: entry2.timestamp,
      event: entry2.event,
      data: entry2.data,
      previousHash: entry2.previousHash
    })).digest('hex');

    await fetch(`${serverUrl}/api/ledger/source2/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries: [entry2] })
    });

    // Check sources
    const resp = await fetch(`${serverUrl}/api/ledger/sources`, {
      headers: { authorization: `Bearer ${adminToken}` }
    });

    const data = await resp.json() as { sources: Array<{ source: string; count: number }> };
    expect(data.sources.length).toBe(2);
    expect(data.sources.find(s => s.source === 'source1')?.count).toBe(1);
    expect(data.sources.find(s => s.source === 'source2')?.count).toBe(1);
  });

  it('filters search by event type', async () => {
    // Push multiple events
    const entry1: LedgerEntry = {
      timestamp: '2024-01-01T00:00:00.000Z',
      event: 'kill',
      data: { foo: 'bar' },
      previousHash: '',
      hash: ''
    };
    entry1.hash = createHash('sha256').update(JSON.stringify({
      timestamp: entry1.timestamp,
      event: entry1.event,
      data: entry1.data,
      previousHash: entry1.previousHash
    })).digest('hex');

    const entry2: LedgerEntry = {
      timestamp: '2024-01-01T00:01:00.000Z',
      event: 'resume',
      data: { foo: 'baz' },
      previousHash: entry1.hash,
      hash: ''
    };
    entry2.hash = createHash('sha256').update(JSON.stringify({
      timestamp: entry2.timestamp,
      event: entry2.event,
      data: entry2.data,
      previousHash: entry2.previousHash
    })).digest('hex');

    await fetch(`${serverUrl}/api/ledger/test-source/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries: [entry1, entry2] })
    });

    // Search for kill events
    const resp = await fetch(`${serverUrl}/api/ledger/search?type=kill`, {
      headers: { authorization: `Bearer ${adminToken}` }
    });

    const data = await resp.json() as { entries: LedgerEntry[] };
    expect(data.entries.length).toBe(1);
    expect(data.entries[0].event).toBe('kill');
  });

  it('enforces auth 401/403', async () => {
    // No token
    let resp = await fetch(`${serverUrl}/api/ledger/sources`);
    expect(resp.status).toBe(401);

    // Viewer can't push
    const entry: LedgerEntry = {
      timestamp: '2024-01-01T00:00:00.000Z',
      event: 'test',
      data: {},
      previousHash: '',
      hash: ''
    };
    entry.hash = createHash('sha256').update(JSON.stringify({
      timestamp: entry.timestamp,
      event: entry.event,
      data: entry.data,
      previousHash: entry.previousHash
    })).digest('hex');

    resp = await fetch(`${serverUrl}/api/ledger/test/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer viewer-token'
      },
      body: JSON.stringify({ fromIndex: 0, entries: [entry] })
    });
    expect(resp.status).toBe(403);
  });

  it('validates source id rejects path traversal', async () => {
    const entry: LedgerEntry = {
      timestamp: '2024-01-01T00:00:00.000Z',
      event: 'test',
      data: {},
      previousHash: '',
      hash: ''
    };
    entry.hash = createHash('sha256').update(JSON.stringify({
      timestamp: entry.timestamp,
      event: entry.event,
      data: entry.data,
      previousHash: entry.previousHash
    })).digest('hex');

    // Try source with .. in it
    const resp = await fetch(`${serverUrl}/api/ledger/evil..path/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries: [entry] })
    });

    expect(resp.status).toBe(400);

    // Also try uppercase (should fail validation)
    const resp2 = await fetch(`${serverUrl}/api/ledger/Evil/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries: [entry] })
    });

    expect(resp2.status).toBe(400);
  });

  it('hash function matches AuditLedger', async () => {
    const repoDir = join(tmpDir, 'test-repo');
    mkdirSync(join(repoDir, '.archrig'), { recursive: true });

    const ledger = new AuditLedger(join(repoDir, '.archrig', 'ledger.jsonl'));
    ledger.append('test_event', { foo: 'bar' });

    const entries = ledger.entries();
    expect(entries.length).toBe(1);

    // Push to central
    const resp = await fetch(`${serverUrl}/api/ledger/hash-test/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries })
    });

    expect(resp.status).toBe(200);

    // Verify on central
    const verifyResp = await fetch(`${serverUrl}/api/ledger/hash-test/verify`, {
      headers: { authorization: `Bearer ${adminToken}` }
    });

    const verifyData = await verifyResp.json() as { valid: boolean; errors: string[] };
    expect(verifyData.valid).toBe(true);
  });

  it('pushLedger handles 409 resync', async () => {
    const repoDir = join(tmpDir, 'test-repo');
    mkdirSync(join(repoDir, '.archrig'), { recursive: true });

    // Create config
    writeFileSync(join(repoDir, 'archrig.yaml'), `
org:
  name: test-org
ledger:
  central:
    url: ${serverUrl}
    source: resync-test
`);

    const ledger = new AuditLedger(join(repoDir, '.archrig', 'ledger.jsonl'));
    ledger.append('event1', { foo: 'bar' });
    ledger.append('event2', { foo: 'baz' });

    // Manually push first entry to simulate ahead state
    const entries = ledger.entries();
    await fetch(`${serverUrl}/api/ledger/resync-test/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${adminToken}`
      },
      body: JSON.stringify({ fromIndex: 0, entries: [entries[0]] })
    });

    // Try to push from wrong index (should resync)
    await pushLedger(
      {
        ledgerPath: join(repoDir, '.archrig', 'ledger.jsonl'),
        central: { url: serverUrl, source: 'resync-test' }
      },
      repoDir,
      { token: adminToken }
    );

    // Verify all entries pushed
    const sourcesResp = await fetch(`${serverUrl}/api/ledger/sources`, {
      headers: { authorization: `Bearer ${adminToken}` }
    });
    const sourcesData = await sourcesResp.json() as { sources: Array<{ source: string; count: number }> };
    const source = sourcesData.sources.find(s => s.source === 'resync-test');
    expect(source?.count).toBeGreaterThanOrEqual(2);
  });
});
