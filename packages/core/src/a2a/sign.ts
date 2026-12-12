// OWNER: worker C (identity, keys, ledger anchoring, agent to agent signing).
// Agent-to-agent message signing and verification (AR-DEF-08).

import { sign as cryptoSign, verify as cryptoVerify, createHash, randomBytes } from 'crypto';

export interface Envelope {
  v: number;
  from: string;
  to: string;
  ts: string;
  nonce: string;
  bodyHash: string;
  body: Record<string, unknown>;
  sig: string;
}

/** Sign an agent-to-agent message envelope with ed25519. */
export function signEnvelope(privateKeyPem: string, payload: { from: string; to: string; body: Record<string, unknown> }): Envelope {
  const bodyJson = JSON.stringify(payload.body);
  const bodyHash = createHash('sha256').update(bodyJson).digest('hex');

  const envelope = {
    v: 1,
    from: payload.from,
    to: payload.to,
    ts: new Date().toISOString(),
    nonce: randomBytes(16).toString('hex'),
    bodyHash,
    body: payload.body
  };

  // Sign everything except the signature itself
  const signData = JSON.stringify({
    v: envelope.v,
    from: envelope.from,
    to: envelope.to,
    ts: envelope.ts,
    nonce: envelope.nonce,
    bodyHash: envelope.bodyHash
  });

  // Ed25519 has its own signing algorithm, doesn't use SHA256
  const signBuffer = Buffer.from(signData, 'utf-8');
  const signatureBuffer = cryptoSign(null, signBuffer, { key: privateKeyPem, format: 'pem' });
  const signature = signatureBuffer.toString('base64');

  return {
    ...envelope,
    sig: signature
  };
}

/** Verify an agent-to-agent message envelope. */
export function verifyEnvelope(
  publicKeyPem: string,
  envelope: Envelope,
  opts?: { maxAgeSeconds?: number; seenNonces?: Set<string> }
): { valid: boolean; error?: string } {
  try {
    // Check version
    if (envelope.v !== 1) {
      return { valid: false, error: 'unsupported envelope version' };
    }

    // Verify body hash
    const bodyJson = JSON.stringify(envelope.body);
    const expectedHash = createHash('sha256').update(bodyJson).digest('hex');
    if (envelope.bodyHash !== expectedHash) {
      return { valid: false, error: 'body hash mismatch' };
    }

    // Verify signature
    const signData = JSON.stringify({
      v: envelope.v,
      from: envelope.from,
      to: envelope.to,
      ts: envelope.ts,
      nonce: envelope.nonce,
      bodyHash: envelope.bodyHash
    });

    // Ed25519 has its own signing algorithm
    const dataBuffer = Buffer.from(signData, 'utf-8');
    const signatureBuffer = Buffer.from(envelope.sig, 'base64');
    const valid = cryptoVerify(null, dataBuffer, { key: publicKeyPem, format: 'pem' }, signatureBuffer);
    if (!valid) {
      return { valid: false, error: 'invalid signature' };
    }

    // Check freshness
    const maxAge = opts?.maxAgeSeconds || 300; // Default 5 minutes
    const envelopeTime = new Date(envelope.ts).getTime();
    const now = Date.now();

    if (now - envelopeTime > maxAge * 1000) {
      return { valid: false, error: 'envelope too old' };
    }

    // Check replay (if nonce tracking is enabled)
    if (opts?.seenNonces) {
      if (opts.seenNonces.has(envelope.nonce)) {
        return { valid: false, error: 'nonce already seen (replay attack)' };
      }
      opts.seenNonces.add(envelope.nonce);
    }

    return { valid: true };
  } catch (err) {
    return { valid: false, error: `verification failed: ${err instanceof Error ? err.message : String(err)}` };
  }
}
