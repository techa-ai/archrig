// OWNER: worker C (identity, keys, ledger anchoring, agent to agent signing).
// Key generation and loading for agent identity and anchoring.

import { randomBytes, generateKeyPairSync } from 'crypto';
import { existsSync, mkdirSync, writeFileSync, readFileSync, chmodSync } from 'fs';
import { join, dirname } from 'path';
import { stateDir } from '../runtime/contracts.js';

/** Generate HMAC signing key and ed25519 keypair for agent identity and anchoring. */
export function generateKeys(root: string, opts?: { force?: boolean }): void {
  const keysDir = join(stateDir(root), 'keys');
  mkdirSync(keysDir, { recursive: true, mode: 0o700 });

  const signingKeyPath = join(keysDir, 'signing.key');
  const ed25519PrivPath = join(keysDir, 'ed25519.pem');
  const ed25519PubPath = join(keysDir, 'ed25519.pub.pem');

  // Check for existing keys
  if (!opts?.force) {
    if (existsSync(signingKeyPath) || existsSync(ed25519PrivPath)) {
      throw new Error('Keys already exist. Use --force to overwrite.');
    }
  }

  // Generate HMAC signing key (32 random bytes)
  const hmacKey = randomBytes(32).toString('hex');
  writeFileSync(signingKeyPath, hmacKey, { mode: 0o600 });

  // Generate ed25519 keypair
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' }
  });

  writeFileSync(ed25519PrivPath, privateKey, { mode: 0o600 });
  writeFileSync(ed25519PubPath, publicKey, { mode: 0o644 });

  // Ensure directory is locked down
  chmodSync(keysDir, 0o700);
}

/** Load the HMAC signing key from ARCHRIG_SIGNING_KEY (hex) or .archrig/keys/signing.key (created 0600). */
export function loadSigningKey(root: string): Buffer {
  // Check environment variable first
  const envKey = process.env.ARCHRIG_SIGNING_KEY;
  if (envKey) {
    return Buffer.from(envKey, 'hex');
  }

  // Load from file
  const keyPath = join(stateDir(root), 'keys', 'signing.key');
  if (!existsSync(keyPath)) {
    // Auto-generate if missing
    generateKeys(root);
  }

  const keyHex = readFileSync(keyPath, 'utf-8').trim();
  return Buffer.from(keyHex, 'hex');
}

/** Load ed25519 private key from .archrig/keys/ed25519.pem. */
export function loadEd25519PrivateKey(root: string): string {
  const keyPath = join(stateDir(root), 'keys', 'ed25519.pem');
  if (!existsSync(keyPath)) {
    throw new Error('ed25519 private key not found. Run archrig keys generate first.');
  }
  return readFileSync(keyPath, 'utf-8');
}

/** Load ed25519 public key from .archrig/keys/ed25519.pub.pem or a specified path. */
export function loadEd25519PublicKey(root: string, path?: string): string {
  const keyPath = path || join(stateDir(root), 'keys', 'ed25519.pub.pem');
  if (!existsSync(keyPath)) {
    throw new Error(`ed25519 public key not found at ${keyPath}`);
  }
  return readFileSync(keyPath, 'utf-8');
}
