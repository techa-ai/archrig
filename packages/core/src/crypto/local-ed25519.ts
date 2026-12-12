// Local ed25519 signer using keys from .archrig/keys/ed25519.pem.
// Default algorithm for backward compatibility.

import { sign as cryptoSign, verify as cryptoVerify, createPublicKey } from 'crypto';
import { Signer, SignatureResult, Verifier } from './signer.js';
import { loadEd25519PrivateKey, loadEd25519PublicKey } from '../identity/keys.js';

export class LocalEd25519Signer implements Signer {
  algorithm = 'ed25519' as const;
  keyId: string;
  private privateKeyPem: string;

  constructor(root: string, keyId?: string) {
    this.privateKeyPem = loadEd25519PrivateKey(root);
    this.keyId = keyId || 'local-ed25519';
  }

  async sign(data: Buffer): Promise<SignatureResult> {
    const signature = cryptoSign(null, data, { key: this.privateKeyPem, format: 'pem' });
    return {
      algorithm: this.algorithm,
      keyId: this.keyId,
      signature
    };
  }

  async publicKeyPem(): Promise<string> {
    const publicKey = createPublicKey({ key: this.privateKeyPem, format: 'pem' });
    return publicKey.export({ type: 'spki', format: 'pem' }) as string;
  }
}

export class Ed25519Verifier implements Verifier {
  verify(data: Buffer, signature: Buffer, publicKeyPem: string, algorithm: 'ed25519'): boolean {
    if (algorithm !== 'ed25519') {
      return false;
    }
    try {
      return cryptoVerify(null, data, { key: publicKeyPem, format: 'pem' }, signature);
    } catch {
      return false;
    }
  }
}
