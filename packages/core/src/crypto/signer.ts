// Pluggable signature interface for ledger anchoring and agent tokens.
// Supports ed25519, ECDSA P-256 and P-384 for ISM compliance.

export type SignatureAlgorithm = 'ed25519' | 'ecdsa-p256-sha256' | 'ecdsa-p384-sha384';

export interface SignatureResult {
  algorithm: SignatureAlgorithm;
  keyId: string;
  signature: Buffer;
}

export interface Signer {
  /** Algorithm identifier (must be one of: ed25519, ecdsa-p256-sha256, ecdsa-p384-sha384). */
  algorithm: SignatureAlgorithm;

  /** Key identifier for signature attribution and verification. */
  keyId: string;

  /** Sign the given data, returning the raw signature bytes. */
  sign(data: Buffer): Promise<SignatureResult>;

  /** Export the public key in PEM format for verification. */
  publicKeyPem(): Promise<string>;
}

export interface Verifier {
  /** Verify a signature against the given data and public key PEM. */
  verify(data: Buffer, signature: Buffer, publicKeyPem: string, algorithm: SignatureAlgorithm): boolean;
}
