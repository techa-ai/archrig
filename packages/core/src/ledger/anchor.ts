// Ledger anchoring with pluggable signatures to detect history rewriting (AR-WCH-01).

import { createHash, createPublicKey } from 'crypto';
import { appendFileSync, readFileSync, existsSync, mkdirSync } from 'fs';
import { dirname, join } from 'path';
import { AuditLedger } from './index.js';
import { loadEd25519PublicKey } from '../identity/keys.js';
import { EVENTS } from '../runtime/contracts.js';
import { Signer, SignatureAlgorithm } from '../crypto/signer.js';
import { LocalEd25519Signer } from '../crypto/local-ed25519.js';
import { verifySignature } from '../crypto/verify.js';
import { requestTimestamp, verifyTimestamp } from './timestamp.js';

export interface TimestampInfo {
  tsa: string;
  genTime: string;
  token: string;
  tsaCertFingerprint: string;
}

export interface Checkpoint {
  org: string;
  count: number;
  headHash: string;
  time: string;
  signature: string;
  algorithm?: SignatureAlgorithm;
  keyId?: string;
  publicKey?: string;
  timestamp?: TimestampInfo;
}

/** Write a signed checkpoint to an anchor file outside the repo. */
export async function writeCheckpoint(root: string, opts: {
  to?: string;
  org: string;
  ledgerPath?: string;
  signer?: Signer;
  tsaUrl?: string;
  tsaCertPath?: string;
}): Promise<void> {
  const ledger = new AuditLedger(opts.ledgerPath || join(root, '.archrig', 'ledger.jsonl'));

  // Get ledger head
  const entries = ledger.entries();
  const count = entries.length;
  const headHash = count > 0 ? entries[count - 1].hash : '';

  const baseCheckpoint = {
    org: opts.org,
    count,
    headHash,
    time: new Date().toISOString()
  };

  // Use provided signer or default to ed25519 for backward compatibility
  const signer = opts.signer || new LocalEd25519Signer(root);
  const publicKey = await signer.publicKeyPem();

  // Build the checkpoint payload with algorithm and keyId
  const checkpointToSign = {
    ...baseCheckpoint,
    algorithm: signer.algorithm,
    keyId: signer.keyId
  };

  // Sign the checkpoint bytes (including algorithm and keyId)
  const signedBytes = Buffer.from(JSON.stringify(checkpointToSign), 'utf-8');
  const result = await signer.sign(signedBytes);

  const signedCheckpoint: Checkpoint = {
    ...checkpointToSign,
    signature: result.signature.toString('base64'),
    publicKey
  };

  // Add timestamp if TSA configured
  if (opts.tsaUrl) {
    const trustedCerts = opts.tsaCertPath ? [readFileSync(opts.tsaCertPath, 'utf-8')] : undefined;
    const tsResult = await requestTimestamp(signedBytes, {
      tsaUrl: opts.tsaUrl,
      trustedCerts
    });

    signedCheckpoint.timestamp = {
      tsa: opts.tsaUrl,
      genTime: tsResult.genTime.toISOString(),
      token: tsResult.token.toString('base64'),
      tsaCertFingerprint: tsResult.tsaCertFingerprint
    };
  }

  // Write to anchor location
  const anchorPath = opts.to
    ? join(opts.to, 'archrig-checkpoints.jsonl')
    : join(root, '.archrig', 'anchors', 'archrig-checkpoints.jsonl');
  mkdirSync(dirname(anchorPath), { recursive: true });
  appendFileSync(anchorPath, JSON.stringify(signedCheckpoint) + '\n');

  // Log to ledger
  const auditLedger = new AuditLedger(opts.ledgerPath || join(root, '.archrig', 'ledger.jsonl'));
  auditLedger.append(EVENTS.anchorWritten, {
    org: opts.org,
    count,
    headHash,
    anchorPath,
    algorithm: result.algorithm,
    keyId: result.keyId,
    timestamped: !!opts.tsaUrl
  });
}

/** Compute SPKI DER SHA-256 fingerprint of a PEM public key for trust matching. */
function keyFingerprint(publicKeyPem: string): string {
  const keyObject = createPublicKey({ key: publicKeyPem, format: 'pem' });
  const spkiDer = keyObject.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(spkiDer).digest('hex');
}

/** Check if algorithm matches the key type. */
function algorithmMatchesKey(algorithm: SignatureAlgorithm, publicKeyPem: string): boolean {
  try {
    const keyObject = createPublicKey({ key: publicKeyPem, format: 'pem' });
    const keyType = keyObject.asymmetricKeyType;

    if (algorithm === 'ed25519') {
      return keyType === 'ed25519';
    }

    if (algorithm === 'ecdsa-p256-sha256' || algorithm === 'ecdsa-p384-sha384') {
      if (keyType !== 'ec') return false;
      const details = keyObject.asymmetricKeyDetails as { namedCurve?: string };
      const curve = details?.namedCurve;
      if (algorithm === 'ecdsa-p256-sha256') {
        return curve === 'prime256v1' || curve === 'P-256';
      }
      if (algorithm === 'ecdsa-p384-sha384') {
        return curve === 'secp384r1' || curve === 'P-384';
      }
    }
    return false;
  } catch {
    return false;
  }
}

/** Verify ledger against signed checkpoints using ONLY trusted keys. */
export function verifyAgainstCheckpoints(root: string, opts?: {
  anchorsPath?: string;
  publicKeyPath?: string;
  ledgerPath?: string;
  trustedKeys?: string[];
  trustedKeysPath?: string;
  tsaCertPath?: string;
}): { valid: boolean; errors: string[] } {
  const errors: string[] = [];

  // First verify the ledger chain itself
  const ledgerPath = opts?.ledgerPath || join(root, '.archrig', 'ledger.jsonl');
  const ledger = new AuditLedger(ledgerPath);
  const chainResult = ledger.verify();

  if (!chainResult.valid) {
    errors.push(...chainResult.errors);
  }

  // Load checkpoints
  const anchorsPath = opts?.anchorsPath || join(root, '.archrig', 'anchors', 'archrig-checkpoints.jsonl');
  if (!existsSync(anchorsPath)) {
    // No checkpoints is not an error, just means no anchoring yet
    return { valid: errors.length === 0, errors };
  }

  // Build trusted keys set from multiple sources
  const trustedKeys: string[] = [];

  // 1. Local .archrig/keys/ed25519.pub.pem if present
  const localEd25519Path = join(root, '.archrig', 'keys', 'ed25519.pub.pem');
  if (existsSync(localEd25519Path)) {
    trustedKeys.push(readFileSync(localEd25519Path, 'utf-8'));
  }

  // 2. Keys from opts.trustedKeys
  if (opts?.trustedKeys) {
    trustedKeys.push(...opts.trustedKeys);
  }

  // 3. Keys from file path
  if (opts?.trustedKeysPath) {
    if (existsSync(opts.trustedKeysPath)) {
      const fileContent = readFileSync(opts.trustedKeysPath, 'utf-8');
      // Split on PEM boundaries and extract all keys
      const pemMatches = fileContent.match(/-----BEGIN PUBLIC KEY-----[\s\S]+?-----END PUBLIC KEY-----/g);
      if (pemMatches) {
        trustedKeys.push(...pemMatches);
      }
    }
  }

  // 4. Keys from env var ARCHRIG_TRUSTED_KEYS_FILE
  const envKeysPath = process.env.ARCHRIG_TRUSTED_KEYS_FILE;
  if (envKeysPath && existsSync(envKeysPath)) {
    const fileContent = readFileSync(envKeysPath, 'utf-8');
    const pemMatches = fileContent.match(/-----BEGIN PUBLIC KEY-----[\s\S]+?-----END PUBLIC KEY-----/g);
    if (pemMatches) {
      trustedKeys.push(...pemMatches);
    }
  }

  if (trustedKeys.length === 0) {
    errors.push('No trusted keys configured. Provide at least one trusted public key via .archrig/keys/ed25519.pub.pem, --trusted-keys, or ARCHRIG_TRUSTED_KEYS_FILE.');
    return { valid: false, errors };
  }

  // Build fingerprint map for trusted keys
  const trustedFingerprints = new Map<string, string>();
  for (const key of trustedKeys) {
    try {
      const fp = keyFingerprint(key);
      trustedFingerprints.set(fp, key);
    } catch (err) {
      errors.push(`Failed to process trusted key: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const checkpointLines = readFileSync(anchorsPath, 'utf-8').split('\n').filter(l => l.trim());
  const entries = ledger.entries();

  // Load TSA certs if provided
  const tsaCerts = opts?.tsaCertPath && existsSync(opts.tsaCertPath)
    ? [readFileSync(opts.tsaCertPath, 'utf-8')]
    : undefined;

  for (let i = 0; i < checkpointLines.length; i++) {
    const checkpoint = JSON.parse(checkpointLines[i]) as Checkpoint;

    // Determine algorithm (old checkpoints have no algorithm field, assume ed25519)
    const algorithm = checkpoint.algorithm || 'ed25519';

    // Build signed payload: old format or new format
    let signedPayload: any;
    if (checkpoint.algorithm) {
      // New format: sign {org, count, headHash, time, algorithm, keyId}
      signedPayload = {
        org: checkpoint.org,
        count: checkpoint.count,
        headHash: checkpoint.headHash,
        time: checkpoint.time,
        algorithm: checkpoint.algorithm,
        keyId: checkpoint.keyId
      };
    } else {
      // Old format: sign {org, count, headHash, time}
      signedPayload = {
        org: checkpoint.org,
        count: checkpoint.count,
        headHash: checkpoint.headHash,
        time: checkpoint.time
      };
    }

    const dataBuffer = Buffer.from(JSON.stringify(signedPayload), 'utf-8');
    const signatureBuffer = Buffer.from(checkpoint.signature, 'base64');

    // Find the trusted key to use
    let trustedKey: string | undefined;

    if (checkpoint.publicKey) {
      // Check if embedded key is trusted
      try {
        const embeddedFp = keyFingerprint(checkpoint.publicKey);
        trustedKey = trustedFingerprints.get(embeddedFp);
        if (!trustedKey) {
          errors.push(`Checkpoint ${i}: signed by a key that is not trusted (fingerprint ${embeddedFp})`);
          continue;
        }
      } catch (err) {
        errors.push(`Checkpoint ${i}: invalid embedded public key: ${err instanceof Error ? err.message : String(err)}`);
        continue;
      }
    } else {
      // No embedded key: try all trusted keys with matching algorithm
      for (const [fp, key] of trustedFingerprints) {
        if (algorithmMatchesKey(algorithm, key)) {
          trustedKey = key;
          break;
        }
      }
      if (!trustedKey) {
        errors.push(`Checkpoint ${i}: no trusted key found for algorithm ${algorithm}`);
        continue;
      }
    }

    // Check algorithm matches the key
    if (!algorithmMatchesKey(algorithm, trustedKey)) {
      errors.push(`Checkpoint ${i}: algorithm ${algorithm} does not match key type`);
      continue;
    }

    // Verify signature
    try {
      const valid = verifySignature(dataBuffer, signatureBuffer, trustedKey, algorithm);
      if (!valid) {
        errors.push(`Checkpoint ${i}: invalid signature`);
        continue;
      }
    } catch (err) {
      errors.push(`Checkpoint ${i}: signature verification failed: ${err instanceof Error ? err.message : String(err)}`);
      continue;
    }

    // Verify timestamp if present
    if (checkpoint.timestamp) {
      try {
        const tokenBuffer = Buffer.from(checkpoint.timestamp.token, 'base64');
        const tsResult = verifyTimestamp(dataBuffer, tokenBuffer, {
          nonce: undefined,
          trustedCerts: tsaCerts
        });
        if (!tsResult.valid) {
          errors.push(`Checkpoint ${i}: timestamp verification failed: ${tsResult.errors.join(', ')}`);
        }
      } catch (err) {
        errors.push(`Checkpoint ${i}: timestamp verification error: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    // Verify count matches ledger
    if (checkpoint.count > entries.length) {
      errors.push(`Checkpoint ${i}: claims ${checkpoint.count} entries but ledger has only ${entries.length}`);
      continue;
    }

    // Verify hash at that position
    if (checkpoint.count > 0) {
      const entryAtCheckpoint = entries[checkpoint.count - 1];
      if (entryAtCheckpoint.hash !== checkpoint.headHash) {
        errors.push(`Checkpoint ${i}: hash mismatch at entry ${checkpoint.count - 1}. Ledger may have been rebuilt.`);
      }
    }
  }

  return { valid: errors.length === 0, errors };
}
