// Pluggable cryptographic signing for ArchRig.

export { Signer, Verifier, SignatureAlgorithm, SignatureResult } from './signer.js';
export { LocalEd25519Signer, Ed25519Verifier } from './local-ed25519.js';
export { LocalEcdsaSigner, EcdsaVerifier } from './local-ecdsa.js';
export { AwsKmsSigner, KmsConfig, KmsCredentials } from './aws-kms.js';
export { Pkcs11Signer, Pkcs11Config } from './pkcs11.js';
export { verifySignature } from './verify.js';
