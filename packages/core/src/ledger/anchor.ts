// OWNER: worker C (identity, keys, ledger anchoring, agent to agent signing).
// Ledger anchoring with ed25519 signatures to detect history rewriting (AR-WCH-01).

import { sign as cryptoSign, verify as cryptoVerify } from 'crypto';
import { appendFileSync, readFileSync, existsSync, mkdirSync } from 'fs';
import { dirname, join } from 'path';
import { AuditLedger } from './index.js';
import { loadEd25519PrivateKey, loadEd25519PublicKey } from '../identity/keys.js';
import { EVENTS } from '../runtime/contracts.js';

export interface Checkpoint {
  org: string;
  count: number;
  headHash: string;
  time: string;
  signature: string;
}

/** Write a signed checkpoint to an anchor file outside the repo. */
export function writeCheckpoint(root: string, opts: { to?: string; org: string; ledgerPath?: string }): void {
  const ledger = new AuditLedger(opts.ledgerPath || join(root, '.archrig', 'ledger.jsonl'));

  // Get ledger head
  const entries = ledger.entries();
  const count = entries.length;
  const headHash = count > 0 ? entries[count - 1].hash : '';

  const checkpoint = {
    org: opts.org,
    count,
    headHash,
    time: new Date().toISOString()
  };

  // Sign with ed25519 (has its own signing algorithm, doesn't use SHA256)
  const privateKey = loadEd25519PrivateKey(root);
  const dataBuffer = Buffer.from(JSON.stringify(checkpoint), 'utf-8');
  const signatureBuffer = cryptoSign(null, dataBuffer, { key: privateKey, format: 'pem' });
  const signature = signatureBuffer.toString('base64');

  const signedCheckpoint: Checkpoint = {
    ...checkpoint,
    signature
  };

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
    anchorPath
  });
}

/** Verify ledger against signed checkpoints. */
export function verifyAgainstCheckpoints(root: string, opts?: { anchorsPath?: string; publicKeyPath?: string; ledgerPath?: string }): { valid: boolean; errors: string[] } {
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

  const publicKey = loadEd25519PublicKey(root, opts?.publicKeyPath);
  const checkpointLines = readFileSync(anchorsPath, 'utf-8').split('\n').filter(l => l.trim());
  const entries = ledger.entries();

  for (let i = 0; i < checkpointLines.length; i++) {
    const checkpoint = JSON.parse(checkpointLines[i]) as Checkpoint;

    // Verify signature (ed25519 has its own algorithm)
    const { signature, ...data } = checkpoint;
    const dataBuffer = Buffer.from(JSON.stringify(data), 'utf-8');
    const signatureBuffer = Buffer.from(signature, 'base64');

    try {
      const valid = cryptoVerify(null, dataBuffer, { key: publicKey, format: 'pem' }, signatureBuffer);
      if (!valid) {
        errors.push(`Checkpoint ${i}: invalid signature`);
        continue;
      }
    } catch (err) {
      errors.push(`Checkpoint ${i}: signature verification failed: ${err instanceof Error ? err.message : String(err)}`);
      continue;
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
