// OWNER: worker C (verify, anchor) + worker L (push, serve)
import { AuditLedger } from '../../ledger/index.js';
import { writeCheckpoint, verifyAgainstCheckpoints } from '../../ledger/anchor.js';
import { pushLedger, createCentralLedgerHandler } from '../../ledger/central.js';
import { loadConfig } from '../../policy/loader.js';
import { findConfig } from '../util.js';
import { existsSync, statSync } from 'fs';
import { join } from 'path';
import { createServer } from 'http';
import type { Principal } from '../../runtime/contracts.js';
import { randomBytes } from 'crypto';
import { loadSession } from '../../sso/login.js';

const CHECKPOINTS = 'archrig-checkpoints.jsonl';

/** Anchor location: --flag, else ledger.anchors[0] from config. A directory means <dir>/archrig-checkpoints.jsonl. */
function anchorFile(explicit: string | undefined): string | undefined {
  let p = explicit;
  if (!p) {
    try { p = loadConfig(findConfig()).ledger?.anchors?.[0]; } catch { p = undefined; }
  }
  if (!p) return undefined;
  return existsSync(p) && statSync(p).isDirectory() ? join(p, CHECKPOINTS) : p.endsWith('.jsonl') ? p : join(p, CHECKPOINTS);
}

function parseArgs(args: string[]): Map<string, string> {
  const parsed = new Map<string, string>();
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      const key = args[i].slice(2);
      const value = args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : '';
      parsed.set(key, value);
      if (value) i++;
    }
  }
  return parsed;
}

export async function run(args: string[]): Promise<void> {
  const subcommand = args[0];
  const root = process.cwd();

  if (subcommand === 'verify') {
    const params = parseArgs(args.slice(1));
    const anchorsPath = params.get('anchors');
    const publicKeyPath = params.get('pubkey');

    // Chain verification
    const ledger = new AuditLedger('.archrig/ledger.jsonl');
    const chainResult = ledger.verify();

    if (!chainResult.valid) {
      console.error('Ledger chain verification failed:');
      chainResult.errors.forEach(err => console.error(`  ${err}`));
      process.exit(1);
    }

    console.log('Ledger chain verification passed.');

    // Checkpoint verification (if anchors exist)
    const file = anchorFile(anchorsPath);
    if (!file || !existsSync(file)) {
      if (anchorsPath) {
        console.error(`No checkpoints found at ${file ?? anchorsPath}.`);
        process.exit(1);
      }
      console.log('No checkpoints yet: only the chain was checked. Run archrig ledger anchor to protect history.');
      return;
    }
    const checkpointResult = verifyAgainstCheckpoints(root, { anchorsPath: file, publicKeyPath });
    if (!checkpointResult.valid) {
      console.error('Checkpoint verification failed:');
      checkpointResult.errors.forEach(err => console.error(`  ${err}`));
      process.exit(1);
    }
    console.log(`Checkpoint verification passed against ${file}.`);
  } else if (subcommand === 'anchor') {
    const params = parseArgs(args.slice(1));
    const to = params.get('to');

    try {
      const config = loadConfig(findConfig());
      const org = config.org.name;
      const dest = to || config.ledger?.anchors?.[0];

      writeCheckpoint(root, { to: dest, org });
      console.log(`Checkpoint written${dest ? ` to ${dest}/${CHECKPOINTS}` : ' to .archrig/anchors'}.`);
      if (!dest) console.log('Warning: the default location is inside the repo. Anchor to a place the ledger writer cannot change.');
    } catch (err) {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  } else if (subcommand === 'push') {
    const params = parseArgs(args.slice(1));
    const url = params.get('url');
    let token = params.get('token') || process.env.ARCHRIG_CENTRAL_TOKEN;

    try {
      const configPath = findConfig();
      const config = loadConfig(configPath);
      const ledgerPath = join(root, config.ledger?.path || '.archrig/ledger.jsonl');
      const central = config.ledger?.central;
      // Fall back to the stored SSO session from archrig login.
      if (!token && config.sso?.issuer) token = loadSession(config.sso.issuer)?.idToken;

      if (!central?.url && !url) {
        console.error('Error: No central ledger url configured. Set ledger.central.url in archrig.yaml or use --url.');
        process.exit(1);
      }

      if (!central?.source) {
        console.error('Error: No source configured. Set ledger.central.source in archrig.yaml.');
        process.exit(1);
      }

      await pushLedger(
        { ledgerPath, central: { url: url || central.url!, source: central.source } },
        root,
        { url, token }
      );
    } catch (err) {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  } else if (subcommand === 'serve') {
    const params = parseArgs(args.slice(1));
    const dataDir = params.get('data');
    const port = parseInt(params.get('port') || '0', 10);

    if (!dataDir) {
      console.error('Error: --data directory required');
      process.exit(1);
    }

    // Generate local admin token
    const adminToken = randomBytes(32).toString('hex');

    // Simple local authenticate function
    const authenticate = async (req: { headers: Record<string, string | string[] | undefined> }): Promise<Principal | null> => {
      const auth = req.headers.authorization;
      if (!auth || typeof auth !== 'string') return null;

      const token = auth.replace(/^Bearer\s+/i, '');
      if (token === adminToken) {
        return {
          subject: 'local-admin',
          roles: ['admin', 'agent', 'viewer'],
          via: 'local'
        };
      }

      return null;
    };

    const handler = createCentralLedgerHandler({ dataDir, authenticate });

    const server = createServer(async (req, res) => {
      const handled = await handler(req, res);
      if (!handled) {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('Not Found');
      }
    });

    server.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      console.log(`Central ledger collector listening on http://127.0.0.1:${actualPort}`);
      console.log(`Admin token: ${adminToken}`);
      console.log(`Data directory: ${dataDir}`);
      console.log('\nUse this token with --token or ARCHRIG_CENTRAL_TOKEN.');
    });

    // Keep process alive
    await new Promise(() => {});
  } else {
    console.error('Usage: archrig ledger <verify|anchor|push|serve> [options]');
    console.error('  verify [--anchors dir] [--pubkey file]');
    console.error('  anchor [--to dir]');
    console.error('  push [--url URL] [--token TOKEN]');
    console.error('  serve --data DIR [--port PORT]');
    process.exit(1);
  }
}
