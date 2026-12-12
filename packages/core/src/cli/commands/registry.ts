// Registry CLI commands (serve, publish, pull, status).
// OWNER: worker J.

import { createServer } from 'http';
import { randomBytes } from 'crypto';
import { existsSync, readFileSync } from 'fs';
import { join } from 'path';
import { createPublicKey } from 'crypto';
import { loadConfig } from '../../policy/loader.js';
import { loadSession } from '../../sso/login.js';

function flagValue(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : undefined;
}
import { findConfig } from '../util.js';
import { createRegistryHandler } from '../../registry/server.js';
import { pullPolicies, loadCachedPolicies } from '../../registry/client.js';
import { loadEd25519PrivateKey } from '../../identity/keys.js';
import { Principal } from '../../runtime/contracts.js';
import { EVENTS } from '../../runtime/contracts.js';
import { AuditLedger } from '../../ledger/index.js';
import { stateDir } from '../../runtime/contracts.js';

export async function run(args: string[]): Promise<void> {
  const command = args[0];

  if (command === 'serve') {
    await serve(args.slice(1));
  } else if (command === 'publish') {
    await publish(args.slice(1));
  } else if (command === 'pull') {
    await pull(args.slice(1));
  } else if (command === 'status') {
    await status(args.slice(1));
  } else {
    console.error('Usage: archrig registry <serve|publish|pull|status>');
    process.exit(1);
  }
}

async function serve(args: string[]): Promise<void> {
  let dataDir = '';
  let port = 0;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--data' && i + 1 < args.length) {
      dataDir = args[++i];
    } else if (args[i] === '--port' && i + 1 < args.length) {
      port = parseInt(args[++i]);
    }
  }

  if (!dataDir) {
    console.error('--data <dir> required');
    process.exit(1);
  }

  // Generate a local admin token
  const adminToken = randomBytes(32).toString('hex');
  console.log(`Admin token: ${adminToken}`);
  console.log(`Use this token in the Authorization: Bearer <token> header`);

  // Simple local auth
  const authenticate = async (req: any): Promise<Principal | null> => {
    const auth = req.headers.authorization;
    if (!auth || !auth.startsWith('Bearer ')) return null;
    const token = auth.slice(7);
    if (token !== adminToken) return null;
    return {
      subject: 'local-admin',
      roles: ['admin', 'approver', 'agent', 'viewer'],
      via: 'local'
    };
  };

  // Load signing key from current directory
  const root = process.cwd();
  const signingKeyPem = loadEd25519PrivateKey(root);
  const signingKey = { key: signingKeyPem, format: 'pem' as const };

  const handler = createRegistryHandler({
    dataDir,
    authenticate,
    signingKey: signingKey as any,
    ledgerPath: join(root, '.archrig', 'ledger.jsonl')
  });

  const server = createServer(async (req, res) => {
    try {
      const handled = await handler(req, res);
      if (!handled) {
        res.writeHead(404);
        res.end(JSON.stringify({ error: 'not found' }));
      }
    } catch (err) {
      console.error('Request error:', err);
      res.writeHead(500);
      res.end(JSON.stringify({ error: 'internal server error' }));
    }
  });

  server.listen(port, '127.0.0.1', () => {
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr ? addr.port : port;
    console.log(`Registry server listening on http://127.0.0.1:${actualPort}`);
  });
}

async function publish(args: string[]): Promise<void> {
  let org = '';
  let team: string | undefined;
  let file = '';
  let url = '';
  let token = '';

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--org' && i + 1 < args.length) {
      org = args[++i];
    } else if (args[i] === '--team' && i + 1 < args.length) {
      team = args[++i];
    } else if (args[i] === '--file' && i + 1 < args.length) {
      file = args[++i];
    } else if (args[i] === '--url' && i + 1 < args.length) {
      url = args[++i];
    } else if (args[i] === '--token' && i + 1 < args.length) {
      token = args[++i];
    }
  }

  if (!org || !file || !url || !token) {
    console.error('Usage: archrig registry publish --org <org> [--team <team>] --file <layer.yaml> --url <url> --token <token>');
    process.exit(1);
  }

  if (!existsSync(file)) {
    console.error(`File not found: ${file}`);
    process.exit(1);
  }

  const yaml = await import('js-yaml');
  const content = readFileSync(file, 'utf-8');
  const layer = yaml.load(content);

  const publishUrl = team ? `${url}/api/registry/${org}/${team}` : `${url}/api/registry/${org}`;

  const response = await fetch(publishUrl, {
    method: 'POST',
    headers: {
      'authorization': `Bearer ${token}`,
      'content-type': 'application/json'
    },
    body: JSON.stringify({ layer })
  });

  if (!response.ok) {
    const error = await response.json() as any;
    console.error(`Publish failed: ${error.error || response.statusText}`);
    process.exit(1);
  }

  const policy = await response.json() as any;
  console.log(`Published ${org}${team ? '/' + team : ''} version ${policy.version}`);
  console.log(`SHA256: ${policy.sha256}`);
}

async function pull(args: string[]): Promise<void> {
  const root = process.cwd();
  const configPath = join(root, findConfig(root));

  if (!existsSync(configPath)) {
    console.error('archrig.yaml not found in current directory');
    process.exit(1);
  }

  const config = loadConfig(configPath, root);

  if (!config.registry?.url || !config.registry.org) {
    console.error('registry.url and registry.org must be set in archrig.yaml');
    process.exit(1);
  }

  console.log(`Pulling policies from ${config.registry.url}...`);

  try {
    // Token: --token, ARCHRIG_REGISTRY_TOKEN, or the stored SSO session (archrig login).
    let token = flagValue(args, '--token') || process.env.ARCHRIG_REGISTRY_TOKEN;
    if (!token && config.sso?.issuer) token = loadSession(config.sso.issuer)?.idToken;
    const pulled = await pullPolicies(config, root, fetch, token);

    if (pulled.fromCache) {
      console.log('Warning: using cached policies (server unavailable)');
    }

    if (pulled.org) {
      console.log(`Org policy: ${config.registry.org} version ${pulled.org.version} (${pulled.org.sha256.slice(0, 8)})`);
    }

    if (pulled.team) {
      console.log(`Team policy: ${config.registry.team} version ${pulled.team.version} (${pulled.team.sha256.slice(0, 8)})`);
    }

    // Log to ledger
    const ledger = new AuditLedger(join(root, '.archrig', 'ledger.jsonl'));
    ledger.append(EVENTS.policyPulled, {
      org: config.registry.org,
      team: config.registry.team || null,
      orgVersion: pulled.org?.version,
      teamVersion: pulled.team?.version,
      orgSha256: pulled.org?.sha256,
      teamSha256: pulled.team?.sha256
    });

    console.log('Policies pulled successfully');
  } catch (err) {
    console.error(`Pull failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

async function status(args: string[]): Promise<void> {
  const root = process.cwd();
  const configPath = join(root, findConfig(root));

  if (!existsSync(configPath)) {
    console.error('archrig.yaml not found in current directory');
    process.exit(1);
  }

  const config = loadConfig(configPath, root);

  if (!config.registry?.url || !config.registry.org) {
    console.log('Registry not configured');
    return;
  }

  console.log(`Registry: ${config.registry.url}`);
  console.log(`Org: ${config.registry.org}`);
  if (config.registry.team) {
    console.log(`Team: ${config.registry.team}`);
  }

  const cached = loadCachedPolicies(config, root);

  if (!cached) {
    console.log('\nStatus: No cached policies (run archrig registry pull)');
    return;
  }

  console.log('\nCached policies:');
  if (cached.org) {
    console.log(`  Org: version ${cached.org.version} (${cached.org.sha256.slice(0, 8)})`);
  }
  if (cached.team) {
    console.log(`  Team: version ${cached.team.version} (${cached.team.sha256.slice(0, 8)})`);
  }

  // Check if cache matches latest
  console.log('\nChecking for updates...');
  try {
    const latest = await pullPolicies(config, root);
    if (latest.org && cached.org && latest.org.version > cached.org.version) {
      console.log(`  Org: update available (latest is version ${latest.org.version})`);
    } else {
      console.log('  Org: up to date');
    }

    if (latest.team && cached.team && latest.team.version > cached.team.version) {
      console.log(`  Team: update available (latest is version ${latest.team.version})`);
    } else if (config.registry.team) {
      console.log('  Team: up to date');
    }
  } catch (err) {
    console.log(`  Could not check for updates: ${err instanceof Error ? err.message : String(err)}`);
  }
}
