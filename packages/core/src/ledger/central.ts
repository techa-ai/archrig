// OWNER: worker L
// Central audit ledger collector: many repos push their hash-chained ledger entries to one collector,
// which verifies each source's chain and serves a combined, queryable view.

import { createHash } from 'crypto';
import { existsSync, mkdirSync, appendFileSync, readFileSync, writeFileSync, unlinkSync, renameSync, chmodSync, readdirSync } from 'fs';
import { join } from 'path';
import type { IncomingMessage, ServerResponse } from 'http';
import type { Principal, Authenticate, RouteHandler } from '../runtime/contracts.js';
import { readJsonBody, sendJson } from '../runtime/contracts.js';
import type { LedgerEntry } from '../types.js';

interface SourceState {
  count: number;
  headHash: string;
  lastPush?: string;
}

interface ForkAlert {
  time: string;
  source: string;
  index: number;
  storedHash: string;
  receivedHash: string;
}

interface PushRequest {
  fromIndex: number;
  entries: LedgerEntry[];
}

/** Recompute entry hash using the same algorithm as AuditLedger. */
function computeEntryHash(entry: Omit<LedgerEntry, 'hash'>): string {
  const entryContent = JSON.stringify({
    timestamp: entry.timestamp,
    event: entry.event,
    data: entry.data,
    previousHash: entry.previousHash
  });
  return createHash('sha256').update(entryContent).digest('hex');
}

/** Validate source id: [a-z0-9._/-]{1,100}, no '..' */
function validateSourceId(source: string): boolean {
  if (!source || source.length > 100) return false;
  if (source.includes('..')) return false;
  return /^[a-z0-9._/-]+$/.test(source);
}

/** Load source state from disk. */
function loadSourceState(dataDir: string, source: string): SourceState {
  const statePath = join(dataDir, source, 'state.json');
  if (!existsSync(statePath)) {
    return { count: 0, headHash: '' };
  }
  return JSON.parse(readFileSync(statePath, 'utf-8')) as SourceState;
}

/** Save source state atomically. */
function saveSourceState(dataDir: string, source: string, state: SourceState): void {
  const sourceDir = join(dataDir, source);
  mkdirSync(sourceDir, { recursive: true, mode: 0o700 });

  const statePath = join(sourceDir, 'state.json');
  const tmpPath = `${statePath}.tmp`;

  writeFileSync(tmpPath, JSON.stringify(state), { mode: 0o600 });
  existsSync(statePath) && unlinkSync(statePath);
  renameSync(tmpPath, statePath);
  chmodSync(statePath, 0o600);
}

/** Append entries to source ledger. */
function appendEntries(dataDir: string, source: string, entries: LedgerEntry[]): void {
  const sourceDir = join(dataDir, source);
  mkdirSync(sourceDir, { recursive: true, mode: 0o700 });

  const ledgerPath = join(sourceDir, 'ledger.jsonl');
  const lines = entries.map(e => JSON.stringify(e)).join('\n') + '\n';

  if (existsSync(ledgerPath)) {
    appendFileSync(ledgerPath, lines);
  } else {
    writeFileSync(ledgerPath, lines, { mode: 0o600 });
  }
}

/** Record a fork alert. */
function recordForkAlert(dataDir: string, alert: ForkAlert): void {
  const alertsPath = join(dataDir, 'fork-alerts.jsonl');
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });

  const line = JSON.stringify(alert) + '\n';
  if (existsSync(alertsPath)) {
    appendFileSync(alertsPath, line);
  } else {
    writeFileSync(alertsPath, line, { mode: 0o600 });
  }
}

/** Load all fork alerts. */
function loadForkAlerts(dataDir: string): ForkAlert[] {
  const alertsPath = join(dataDir, 'fork-alerts.jsonl');
  if (!existsSync(alertsPath)) return [];

  const lines = readFileSync(alertsPath, 'utf-8').split('\n').filter(l => l.trim());
  return lines.map(line => JSON.parse(line) as ForkAlert);
}

/** Load entries for a source. */
function loadSourceEntries(dataDir: string, source: string, from: number, limit: number): LedgerEntry[] {
  const ledgerPath = join(dataDir, source, 'ledger.jsonl');
  if (!existsSync(ledgerPath)) return [];

  const lines = readFileSync(ledgerPath, 'utf-8').split('\n').filter(l => l.trim());
  const slice = lines.slice(from, from + limit);
  return slice.map(line => JSON.parse(line) as LedgerEntry);
}

/** List all sources with their state. */
function listSources(dataDir: string): Array<{ source: string; state: SourceState }> {
  if (!existsSync(dataDir)) return [];

  const sources: Array<{ source: string; state: SourceState }> = [];
  const scan = (dir: string, prefix: string) => {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory() && entry.name !== '..' && entry.name !== '.') {
        const fullPath = join(dir, entry.name);
        const sourceId = prefix ? `${prefix}/${entry.name}` : entry.name;

        const statePath = join(fullPath, 'state.json');
        if (existsSync(statePath)) {
          sources.push({ source: sourceId, state: loadSourceState(dataDir, sourceId) });
        }

        // Recurse for nested sources
        scan(fullPath, sourceId);
      }
    }
  };

  scan(dataDir, '');
  return sources;
}

/** Verify a source's stored chain. */
function verifySourceChain(dataDir: string, source: string): { valid: boolean; errors: string[] } {
  const ledgerPath = join(dataDir, source, 'ledger.jsonl');
  if (!existsSync(ledgerPath)) return { valid: true, errors: [] };

  const lines = readFileSync(ledgerPath, 'utf-8').split('\n').filter(l => l.trim());
  const errors: string[] = [];
  let previousHash = '';

  for (let i = 0; i < lines.length; i++) {
    const entry = JSON.parse(lines[i]) as LedgerEntry;

    if (entry.previousHash !== previousHash) {
      errors.push(`Entry ${i}: previous hash mismatch`);
    }

    const expectedHash = computeEntryHash({
      timestamp: entry.timestamp,
      event: entry.event,
      data: entry.data,
      previousHash: entry.previousHash
    });

    if (entry.hash !== expectedHash) {
      errors.push(`Entry ${i}: hash verification failed`);
    }

    previousHash = entry.hash;
  }

  return { valid: errors.length === 0, errors };
}

/** Create the central ledger HTTP handler. */
export function createCentralLedgerHandler(opts: {
  dataDir: string;
  authenticate: Authenticate;
}): RouteHandler {
  const { dataDir, authenticate } = opts;

  mkdirSync(dataDir, { recursive: true, mode: 0o700 });

  return async (req: IncomingMessage, res: ServerResponse): Promise<boolean> => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

    // Only handle /api/ledger paths
    if (!url.pathname.startsWith('/api/ledger')) return false;

    // Authenticate
    const principal = await authenticate(req);

    // POST /api/ledger/:source/entries
    const pushMatch = url.pathname.match(/^\/api\/ledger\/([^/]+(?:\/[^/]+)*)\/entries$/);
    if (pushMatch && req.method === 'POST') {
      if (!principal || (!principal.roles.includes('agent') && !principal.roles.includes('admin'))) {
        sendJson(res, principal ? 403 : 401, { error: principal ? 'Forbidden' : 'Unauthorized' });
        return true;
      }

      const source = pushMatch[1];
      if (!validateSourceId(source)) {
        sendJson(res, 400, { error: 'Invalid source id' });
        return true;
      }

      try {
        const body = await readJsonBody(req, 10_000_000) as PushRequest;
        const { fromIndex, entries } = body;

        if (!Array.isArray(entries) || typeof fromIndex !== 'number') {
          sendJson(res, 400, { error: 'Invalid request' });
          return true;
        }

        const state = loadSourceState(dataDir, source);

        // Check contiguity
        if (fromIndex !== state.count) {
          sendJson(res, 409, {
            error: 'Non-contiguous push',
            stored: { count: state.count, headHash: state.headHash }
          });
          return true;
        }

        // Verify chain
        let previousHash = state.headHash;
        for (let i = 0; i < entries.length; i++) {
          const entry = entries[i];

          // Check previous hash
          if (entry.previousHash !== previousHash) {
            // Fork detected
            if (i === 0 && fromIndex > 0) {
              const alert: ForkAlert = {
                time: new Date().toISOString(),
                source,
                index: fromIndex,
                storedHash: state.headHash,
                receivedHash: entry.previousHash
              };
              recordForkAlert(dataDir, alert);

              sendJson(res, 409, {
                error: 'Fork detected',
                stored: { count: state.count, headHash: state.headHash },
                alert
              });
              return true;
            }

            sendJson(res, 400, { error: `Chain broken at entry ${i}` });
            return true;
          }

          // Verify hash
          const expectedHash = computeEntryHash({
            timestamp: entry.timestamp,
            event: entry.event,
            data: entry.data,
            previousHash: entry.previousHash
          });

          if (entry.hash !== expectedHash) {
            sendJson(res, 400, { error: `Invalid hash at entry ${i}` });
            return true;
          }

          previousHash = entry.hash;
        }

        // Append entries
        appendEntries(dataDir, source, entries);

        // Update state
        const newState: SourceState = {
          count: state.count + entries.length,
          headHash: previousHash,
          lastPush: new Date().toISOString()
        };
        saveSourceState(dataDir, source, newState);

        sendJson(res, 200, { accepted: entries.length, count: newState.count });
        return true;
      } catch (err: unknown) {
        const e = err as { status?: number; message: string };
        sendJson(res, e.status || 500, { error: e.message });
        return true;
      }
    }

    // GET /api/ledger/sources
    if (url.pathname === '/api/ledger/sources' && req.method === 'GET') {
      if (!principal || !principal.roles.includes('viewer')) {
        sendJson(res, principal ? 403 : 401, { error: principal ? 'Forbidden' : 'Unauthorized' });
        return true;
      }

      const sources = listSources(dataDir);
      const alerts = loadForkAlerts(dataDir);

      const result = sources.map(({ source, state }) => ({
        source,
        count: state.count,
        headHash: state.headHash,
        lastPush: state.lastPush,
        forkAlerts: alerts.filter(a => a.source === source).length
      }));

      sendJson(res, 200, { sources: result, totalAlerts: alerts.length });
      return true;
    }

    // GET /api/ledger/:source/entries
    const entriesMatch = url.pathname.match(/^\/api\/ledger\/([^/]+(?:\/[^/]+)*)\/entries$/);
    if (entriesMatch && req.method === 'GET') {
      if (!principal || !principal.roles.includes('viewer')) {
        sendJson(res, principal ? 403 : 401, { error: principal ? 'Forbidden' : 'Unauthorized' });
        return true;
      }

      const source = entriesMatch[1];
      if (!validateSourceId(source)) {
        sendJson(res, 400, { error: 'Invalid source id' });
        return true;
      }

      const from = parseInt(url.searchParams.get('from') || '0', 10);
      const limit = Math.min(parseInt(url.searchParams.get('limit') || '100', 10), 1000);

      const entries = loadSourceEntries(dataDir, source, from, limit);
      const state = loadSourceState(dataDir, source);

      sendJson(res, 200, { source, from, count: entries.length, total: state.count, entries });
      return true;
    }

    // GET /api/ledger/search
    if (url.pathname === '/api/ledger/search' && req.method === 'GET') {
      if (!principal || !principal.roles.includes('viewer')) {
        sendJson(res, principal ? 403 : 401, { error: principal ? 'Forbidden' : 'Unauthorized' });
        return true;
      }

      const type = url.searchParams.get('type');
      const agent = url.searchParams.get('agent');
      const since = url.searchParams.get('since');
      const limit = Math.min(parseInt(url.searchParams.get('limit') || '100', 10), 1000);

      const sources = listSources(dataDir);
      const results: Array<LedgerEntry & { source: string }> = [];

      for (const { source } of sources) {
        const entries = loadSourceEntries(dataDir, source, 0, 100000);
        for (const entry of entries) {
          if (type && entry.event !== type) continue;
          if (agent && entry.data.agent !== agent) continue;
          if (since && entry.timestamp < since) continue;

          results.push({ ...entry, source });
          if (results.length >= limit) break;
        }
        if (results.length >= limit) break;
      }

      sendJson(res, 200, { count: results.length, entries: results });
      return true;
    }

    // GET /api/ledger/:source/verify
    const verifyMatch = url.pathname.match(/^\/api\/ledger\/([^/]+(?:\/[^/]+)*)\/verify$/);
    if (verifyMatch && req.method === 'GET') {
      if (!principal || !principal.roles.includes('viewer')) {
        sendJson(res, principal ? 403 : 401, { error: principal ? 'Forbidden' : 'Unauthorized' });
        return true;
      }

      const source = verifyMatch[1];
      if (!validateSourceId(source)) {
        sendJson(res, 400, { error: 'Invalid source id' });
        return true;
      }

      const result = verifySourceChain(dataDir, source);
      sendJson(res, 200, { source, valid: result.valid, errors: result.errors });
      return true;
    }

    return false;
  };
}

/** Push local ledger to a central collector. */
export async function pushLedger(
  config: { ledgerPath: string; central: { url: string; source: string } },
  root: string,
  opts: { url?: string; token?: string; fetchImpl?: typeof fetch; quiet?: boolean }
): Promise<void> {
  const fetchFn = opts.fetchImpl || fetch;
  const log = opts.quiet ? () => {} : (m: string) => console.log(m);
  const url = opts.url || config.central.url;
  const source = config.central.source;

  if (!url || !source) {
    throw new Error('Central ledger url and source must be configured');
  }

  if (!validateSourceId(source)) {
    throw new Error('Invalid source id');
  }

  // Load local ledger
  const { AuditLedger } = await import('./index.js');
  const ledger = new AuditLedger(config.ledgerPath);
  const entries = ledger.entries();

  if (entries.length === 0) {
    log('No entries to push.');
    return;
  }

  // Load last pushed state
  const pushStatePath = join(root, '.archrig', 'central-push.json');
  let lastPushed = 0;
  if (existsSync(pushStatePath)) {
    const state = JSON.parse(readFileSync(pushStatePath, 'utf-8')) as { count: number };
    lastPushed = state.count;
  }

  // Get remote state
  const sourcesResp = await fetchFn(`${url}/api/ledger/sources`, {
    headers: opts.token ? { authorization: `Bearer ${opts.token}` } : {}
  });

  if (!sourcesResp.ok) {
    throw new Error(`Failed to get sources: ${sourcesResp.status}`);
  }

  const sourcesData = await sourcesResp.json() as { sources: Array<{ source: string; count: number }> };
  const remoteSource = sourcesData.sources.find(s => s.source === source);
  const remoteCount = remoteSource?.count || 0;

  // Use the max of local and remote as the starting point
  const fromIndex = Math.max(lastPushed, remoteCount);
  const toPush = entries.slice(fromIndex);

  if (toPush.length === 0) {
    log(`Already up to date (${entries.length} entries).`);
    return;
  }

  log(`Pushing ${toPush.length} entries (from ${fromIndex})...`);

  // Push in batches
  const batchSize = 500;
  let pushed = 0;

  for (let i = 0; i < toPush.length; i += batchSize) {
    const batch = toPush.slice(i, i + batchSize);
    const batchFromIndex = fromIndex + i;

    const pushResp = await fetchFn(`${url}/api/ledger/${source}/entries`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {})
      },
      body: JSON.stringify({ fromIndex: batchFromIndex, entries: batch })
    });

    if (pushResp.status === 409) {
      // Conflict: resync once
      const conflict = await pushResp.json() as { stored: { count: number } };
      log(`Conflict at ${batchFromIndex}, remote has ${conflict.stored.count}. Resyncing...`);

      // Retry from remote count
      const retryBatch = entries.slice(conflict.stored.count, conflict.stored.count + batchSize);
      if (retryBatch.length === 0) break;

      const retryResp = await fetchFn(`${url}/api/ledger/${source}/entries`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {})
        },
        body: JSON.stringify({ fromIndex: conflict.stored.count, entries: retryBatch })
      });

      if (!retryResp.ok) {
        const err = await retryResp.text();
        throw new Error(`Push failed after resync: ${retryResp.status} ${err}`);
      }

      pushed += retryBatch.length;
      log(`  Pushed ${retryBatch.length} (batch ${Math.floor(i / batchSize) + 1})`);
      break;
    }

    if (!pushResp.ok) {
      const err = await pushResp.text();
      throw new Error(`Push failed: ${pushResp.status} ${err}`);
    }

    pushed += batch.length;
    log(`  Pushed ${batch.length} (batch ${Math.floor(i / batchSize) + 1})`);
  }

  // Save pushed state
  mkdirSync(join(root, '.archrig'), { recursive: true });
  writeFileSync(pushStatePath, JSON.stringify({ count: fromIndex + pushed }), { mode: 0o600 });

  // Append ledger_pushed event
  const head = ledger.head();
  ledger.append('ledger_pushed', {
    url,
    source,
    count: fromIndex + pushed,
    headHash: head?.hash || ''
  });

  log(`Pushed ${pushed} entries. Total: ${fromIndex + pushed}.`);
}

/** Team ledgers pushed to this collector, for the console dashboard. */
export function listTeamLedgers(dataDir: string): Array<{ source: string; path: string; count: number; lastPush?: string; forks: number }> {
  const alerts = loadForkAlerts(dataDir);
  return listSources(dataDir).map(({ source, state }) => ({
    source,
    path: join(dataDir, source, 'ledger.jsonl'),
    count: state.count,
    lastPush: state.lastPush,
    forks: alerts.filter((a) => a.source === source).length,
  }));
}
