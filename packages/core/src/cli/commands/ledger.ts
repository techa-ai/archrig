import { AuditLedger } from '../../ledger/index.js';
import { writeCheckpoint, verifyAgainstCheckpoints } from '../../ledger/anchor.js';
import { pushLedger, createCentralLedgerHandler } from '../../ledger/central.js';
import { loadConfig } from '../../policy/loader.js';
import { findConfig } from '../util.js';
import { existsSync, statSync, readFileSync } from 'fs';
import { join } from 'path';
import { createServer } from 'http';
import type { Principal } from '../../runtime/contracts.js';
import { randomBytes } from 'crypto';
import { loadSession } from '../../sso/login.js';
import { Signer } from '../../crypto/signer.js';
import { LocalEd25519Signer } from '../../crypto/local-ed25519.js';
import { LocalEcdsaSigner } from '../../crypto/local-ecdsa.js';
import { AwsKmsSigner } from '../../crypto/aws-kms.js';
import { Pkcs11Signer } from '../../crypto/pkcs11.js';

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

/** Build the signer named by --signer. pkcs11 drives an on premises HSM through OpenSC pkcs11-tool. */
function buildSigner(root: string, params: Map<string, string>): Signer {
  const signerType = params.get('signer') || 'ed25519';
  switch (signerType) {
    case 'ed25519':
      return new LocalEd25519Signer(root);
    case 'p256':
      return new LocalEcdsaSigner(root, 'prime256v1');
    case 'p384':
      return new LocalEcdsaSigner(root, 'secp384r1');
    case 'kms': {
      const kmsKey = params.get('kms-key');
      const kmsRegion = params.get('kms-region') || process.env.AWS_REGION;
      if (!kmsKey) throw new Error('--kms-key required when using --signer kms');
      if (!kmsRegion) throw new Error('--kms-region or AWS_REGION required when using --signer kms');
      return new AwsKmsSigner({ region: kmsRegion, keyId: kmsKey });
    }
    case 'pkcs11': {
      const libraryPath = params.get('pkcs11-module') || process.env.ARCHRIG_PKCS11_MODULE || '';
      if (!libraryPath) throw new Error('--pkcs11-module (or ARCHRIG_PKCS11_MODULE) required when using --signer pkcs11');
      const slot = params.get('pkcs11-slot');
      const token = params.get('pkcs11-token');
      const curve = params.get('pkcs11-curve') || 'p384';
      if (curve !== 'p384' && curve !== 'p256') throw new Error('--pkcs11-curve must be p384 or p256');
      return new Pkcs11Signer({
        libraryPath,
        slot: slot !== undefined && slot !== '' ? Number(slot) : token,
        keyLabel: params.get('pkcs11-key') || undefined,
        keyId: params.get('pkcs11-key-id') || undefined,
        algorithm: curve === 'p256' ? 'ecdsa-p256-sha256' : 'ecdsa-p384-sha384',
        pinEnv: params.get('pkcs11-pin-env') || undefined,
        tool: params.get('pkcs11-tool') || process.env.ARCHRIG_PKCS11_TOOL || undefined,
      });
    }
    default:
      throw new Error(`unknown signer type ${signerType}. Use ed25519, p256, p384, kms or pkcs11.`);
  }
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
    const trustedKeysPath = params.get('trusted-keys');
    const tsaCertPath = params.get('tsa-cert');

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
    const checkpointResult = verifyAgainstCheckpoints(root, {
      anchorsPath: file,
      publicKeyPath,
      trustedKeysPath,
      tsaCertPath
    });
    if (!checkpointResult.valid) {
      console.error('Checkpoint verification failed:');
      checkpointResult.errors.forEach(err => console.error(`  ${err}`));
      process.exit(1);
    }

    // Report timestamps if present
    const checkpoints = readFileSync(file, 'utf-8').split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
    let hasTimestamps = false;
    for (let i = 0; i < checkpoints.length; i++) {
      const cp = checkpoints[i];
      if (cp.timestamp) {
        hasTimestamps = true;
        console.log(`Checkpoint ${i}: timestamped at ${cp.timestamp.genTime} by ${cp.timestamp.tsa}`);
      }
    }

    console.log(`Checkpoint verification passed against ${file}.`);
    if (!trustedKeysPath && !process.env.ARCHRIG_TRUSTED_KEYS_FILE) {
      console.log('Note: the only trusted key was the one in .archrig/keys inside this repository. Someone who can rewrite the repository can replace it. Keep the public key elsewhere and pass it with --trusted-keys.');
    }
  } else if (subcommand === 'anchor') {
    const params = parseArgs(args.slice(1));
    const to = params.get('to');
    const tsaUrl = params.get('tsa');
    const tsaCertPath = params.get('tsa-cert');

    try {
      const config = loadConfig(findConfig());
      const org = config.org.name;
      const dest = to || config.ledger?.anchors?.[0];

      const signer = buildSigner(root, params);

      await writeCheckpoint(root, { to: dest, org, signer, tsaUrl, tsaCertPath });
      console.log(`Checkpoint written${dest ? ` to ${dest}/${CHECKPOINTS}` : ' to .archrig/anchors'}.`);
      if (tsaUrl) {
        console.log(`Timestamped by ${tsaUrl}.`);
      }
      if (!dest) console.log('Warning: the default location is inside the repo. Anchor to a place the ledger writer cannot change.');
    } catch (err) {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  } else if (subcommand === 'pubkey') {
    const params = parseArgs(args.slice(1));

    try {
      const signer = buildSigner(root, params);

      const publicKeyPem = await signer.publicKeyPem();
      console.log(publicKeyPem);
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
    console.error('Usage: archrig ledger <verify|anchor|push|serve|pubkey> [options]');
    console.error('');
    console.error('  verify [--anchors dir] [--trusted-keys file] [--tsa-cert file]');
    console.error('    Verify ledger chain and checkpoints. Trusted keys from:');
    console.error('      - .archrig/keys/ed25519.pub.pem (if present)');
    console.error('      - --trusted-keys <file> (concatenated PEM public keys)');
    console.error('      - ARCHRIG_TRUSTED_KEYS_FILE environment variable');
    console.error('');
    console.error('  anchor [--to dir] [--signer ed25519|p256|p384|kms|pkcs11]');
    console.error('         [--kms-key arn] [--kms-region region]');
    console.error('         [--tsa url] [--tsa-cert file]');
    console.error('    Write a signed checkpoint. Signers:');
    console.error('      ed25519: local key (default, backward compatible)');
    console.error('      p256: ECDSA P-256 (ISM approved)');
    console.error('      p384: ECDSA P-384 (ISM approved, recommended)');
    console.error('      kms: AWS KMS P-384 (requires --kms-key and --kms-region/AWS_REGION)');
    console.error('      pkcs11: on premises HSM via OpenSC pkcs11-tool (--pkcs11-module lib --pkcs11-key label');
    console.error('              [--pkcs11-slot n | --pkcs11-token label] [--pkcs11-curve p384|p256]; PIN in ARCHRIG_PKCS11_PIN)');
    console.error('    TSA: optional RFC 3161 timestamp (requires --tsa and optionally --tsa-cert)');
    console.error('');
    console.error('  pubkey [--signer ed25519|p256|p384|kms] [--kms-key arn] [--kms-region region]');
    console.error('    Print public key PEM for distribution as a trusted key');
    console.error('');
    console.error('  push [--url URL] [--token TOKEN]');
    console.error('    Push ledger to central collector');
    console.error('');
    console.error('  serve --data DIR [--port PORT]');
    console.error('    Run central ledger collector');
    process.exit(1);
  }
}
