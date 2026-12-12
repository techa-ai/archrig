import { createHash } from 'crypto';
import { appendFileSync, readFileSync, existsSync, mkdirSync } from 'fs';
import { dirname } from 'path';
import { LedgerEntry } from '../types.js';

export class AuditLedger {
  constructor(private ledgerPath: string) {
    mkdirSync(dirname(ledgerPath), { recursive: true });
  }

  append(event: string, data: Record<string, unknown>): void {
    const previousHash = this.getLastHash();
    const timestamp = new Date().toISOString();

    const entry: LedgerEntry = {
      timestamp,
      event,
      data,
      hash: '',
      previousHash
    };

    // Calculate hash
    const entryContent = JSON.stringify({
      timestamp: entry.timestamp,
      event: entry.event,
      data: entry.data,
      previousHash: entry.previousHash
    });
    entry.hash = createHash('sha256').update(entryContent).digest('hex');

    appendFileSync(this.ledgerPath, JSON.stringify(entry) + '\n');
  }

  verify(): { valid: boolean; errors: string[] } {
    if (!existsSync(this.ledgerPath)) {
      return { valid: true, errors: [] };
    }

    const errors: string[] = [];
    const lines = readFileSync(this.ledgerPath, 'utf-8').split('\n').filter(l => l.trim());

    let previousHash = '';
    for (let i = 0; i < lines.length; i++) {
      const entry = JSON.parse(lines[i]) as LedgerEntry;

      // Verify previous hash chain
      if (entry.previousHash !== previousHash) {
        errors.push(`Entry ${i}: previous hash mismatch`);
      }

      // Verify entry hash
      const entryContent = JSON.stringify({
        timestamp: entry.timestamp,
        event: entry.event,
        data: entry.data,
        previousHash: entry.previousHash
      });
      const expectedHash = createHash('sha256').update(entryContent).digest('hex');

      if (entry.hash !== expectedHash) {
        errors.push(`Entry ${i}: hash verification failed`);
      }

      previousHash = entry.hash;
    }

    return {
      valid: errors.length === 0,
      errors
    };
  }

  /** Get the last hash in the chain (exposed for anchor module). */
  getLastHash(): string {
    if (!existsSync(this.ledgerPath)) {
      return '';
    }

    const lines = readFileSync(this.ledgerPath, 'utf-8').split('\n').filter(l => l.trim());
    if (lines.length === 0) {
      return '';
    }

    const lastEntry = JSON.parse(lines[lines.length - 1]) as LedgerEntry;
    return lastEntry.hash;
  }

  /** Get all ledger entries (exposed for anchor and stats modules). */
  entries(): LedgerEntry[] {
    if (!existsSync(this.ledgerPath)) {
      return [];
    }

    const lines = readFileSync(this.ledgerPath, 'utf-8').split('\n').filter(l => l.trim());
    return lines.map(line => JSON.parse(line) as LedgerEntry);
  }

  /** Get the head (last entry) of the ledger. */
  head(): LedgerEntry | null {
    const entries = this.entries();
    return entries.length > 0 ? entries[entries.length - 1] : null;
  }
}
