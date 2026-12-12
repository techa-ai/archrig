// OWNER: worker C.
import { signEnvelope, verifyEnvelope } from '../../a2a/sign.js';
import { loadEd25519PrivateKey, loadEd25519PublicKey } from '../../identity/keys.js';
import { readFileSync } from 'fs';

function parseArgs(args: string[]): Map<string, string> {
  const parsed = new Map<string, string>();
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      const key = args[i].slice(2);
      const value = args[i + 1] || '';
      parsed.set(key, value);
      i++;
    }
  }
  return parsed;
}

export async function run(args: string[]): Promise<void> {
  const subcommand = args[0];
  const root = process.cwd();

  if (subcommand === 'sign') {
    const params = parseArgs(args.slice(1));
    const from = params.get('from');
    const to = params.get('to');

    if (!from || !to) {
      console.error('Usage: archrig a2a sign --from <agent> --to <agent>');
      console.error('Body JSON on stdin.');
      process.exit(1);
    }

    try {
      // Read body from stdin
      const bodyJson = readFileSync(0, 'utf-8');
      const body = JSON.parse(bodyJson) as Record<string, unknown>;

      const privateKey = loadEd25519PrivateKey(root);
      const envelope = signEnvelope(privateKey, { from, to, body });

      console.log(JSON.stringify(envelope, null, 2));
    } catch (err) {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  } else if (subcommand === 'verify') {
    const params = parseArgs(args.slice(1));
    const pubkeyPath = params.get('pubkey');

    if (!pubkeyPath) {
      console.error('Usage: archrig a2a verify --pubkey <file>');
      console.error('Envelope JSON on stdin.');
      process.exit(1);
    }

    try {
      // Read envelope from stdin
      const envelopeJson = readFileSync(0, 'utf-8');
      const envelope = JSON.parse(envelopeJson);

      const publicKey = loadEd25519PublicKey(root, pubkeyPath);
      const result = verifyEnvelope(publicKey, envelope);

      if (result.valid) {
        console.log('Envelope verification passed.');
      } else {
        console.error(`Envelope verification failed: ${result.error}`);
        process.exit(1);
      }
    } catch (err) {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  } else {
    console.error('Usage: archrig a2a <sign|verify> ...');
    process.exit(1);
  }
}
