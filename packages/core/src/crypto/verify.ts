// Unified signature verification for all supported algorithms.

import { SignatureAlgorithm } from './signer.js';
import { Ed25519Verifier } from './local-ed25519.js';
import { EcdsaVerifier } from './local-ecdsa.js';

const ed25519Verifier = new Ed25519Verifier();
const ecdsaVerifier = new EcdsaVerifier();

export function verifySignature(data: Buffer, signature: Buffer, publicKeyPem: string, algorithm: SignatureAlgorithm): boolean {
  switch (algorithm) {
    case 'ed25519':
      return ed25519Verifier.verify(data, signature, publicKeyPem, algorithm);
    case 'ecdsa-p256-sha256':
    case 'ecdsa-p384-sha384':
      return ecdsaVerifier.verify(data, signature, publicKeyPem, algorithm);
    default:
      return false;
  }
}
