# ArchRig Cryptographic Signers

This module provides pluggable cryptographic signing for ledger anchoring and agent tokens, using algorithms compatible with Australian federal government requirements.

## Supported Algorithms

### Ed25519

The default algorithm for backward compatibility. All existing keys and tests continue to work unchanged. Ed25519 provides strong security with small keys and fast signing. Note that ed25519 is not on the ASD approved cryptographic algorithms list in the Information Security Manual as of the current ISM, so it is retained as the default only for compatibility. For government deployments, ECDSA P-384 with KMS is recommended.

### ECDSA P-256 (prime256v1) with SHA-256

ASD approved algorithm per ISM 2024. Uses the NIST P-256 elliptic curve with SHA-256 hashing. Suitable for general government use. When configured with P-256, ArchRig uses ASD approved algorithms.

### ECDSA P-384 (secp384r1) with SHA-384

ASD approved algorithm per ISM 2024. Uses the NIST P-384 elliptic curve with SHA-384 hashing. Recommended for SECRET level government deployments and AWS KMS integration. When configured with P-384, ArchRig uses ASD approved algorithms.

## Algorithms and ISM

The Australian Signals Directorate (ASD) Information Security Manual specifies approved cryptographic algorithms for protecting government information. As of 2024:

- ECDSA with P-256 or P-384 curves and SHA-2 family hashing (this module supports both P-256/SHA-256 and P-384/SHA-384)
- Ed25519 is not on the ASD approved list

ArchRig uses ASD approved algorithms when configured with ECDSA P-256 or P-384. It does not claim ISM compliance as a whole, but provides the cryptographic primitives specified by the ISM.

## Key Storage

### Local Keys

Local signers store keys in `.archrig/keys/` with restrictive permissions (0600 for private keys, 0700 for directory). Keys are generated on first use or via `archrig keys generate`.

- `ed25519.pem` - Ed25519 private key (default)
- `ecdsa-prime256v1.pem` - ECDSA P-256 private key
- `ecdsa-secp384r1.pem` - ECDSA P-384 private key

### AWS KMS

For government deployments, AWS KMS provides FIPS 140-2 Level 2 validated hardware security modules. Keys never leave the HSM. The KMS signer uses ECC_NIST_P384 key type with ECDSA_SHA_384 signing algorithm.

Configure via environment variables:

```
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=...
AWS_SECRET_ACCESS_KEY=...
```

Or pass credentials programmatically to the AwsKmsSigner constructor.

## RFC 3161 Trusted Timestamps

The timestamp module provides full RFC 3161 and RFC 5652 compliant timestamping for ledger checkpoints. A trusted timestamp proves that a checkpoint existed at a specific time, independent of the signing key.

### Timestamp Verification

Verification checks all RFC 3161 requirements:
- TimeStampResp status (granted or grantedWithMods)
- SignedData structure and TSTInfo content
- Message hash (SHA-256, SHA-384, or SHA-512) matches the data
- Nonce matches the request (for freshness)
- CMS signature over signedAttrs with content-type and message-digest attributes
- TSA certificate has the timeStamping extended key usage
- genTime is within the certificate validity period
- Signature algorithm (RSA PKCS#1 v1.5 or ECDSA; RSA-PSS is explicitly rejected with a clear error)

### Trusted Keys

Verification uses ONLY trusted keys. Sources (in order of precedence):
- Local .archrig/keys/ed25519.pub.pem (if present)
- opts.trustedKeys (string array of PEM public keys)
- opts.trustedKeysPath (file containing one or more concatenated PEM public keys)
- ARCHRIG_TRUSTED_KEYS_FILE environment variable (file path)

Verification fails if no trusted keys are configured. The embedded public key in a checkpoint may only be used to identify which trusted key to try (by SPKI DER SHA-256 fingerprint). If the embedded key is not in the trusted set, the checkpoint fails with a clear error.

The algorithm field in a checkpoint must match the key type (checked via asymmetricKeyType and namedCurve). New checkpoints sign the payload including algorithm and keyId fields; old checkpoints without an algorithm field are verified as ed25519 over the base payload for backward compatibility.

### Timestamp Trust

If trustedCerts is provided, the TSA signer certificate must equal one of them or be directly issued by one (checked via X509Certificate.checkIssued and signature verification). If no trusted certificates are provided, integrity is verified but the result marks trusted as false.

## Usage

```typescript
import { LocalEd25519Signer } from './crypto/local-ed25519.js';
import { LocalEcdsaSigner } from './crypto/local-ecdsa.js';
import { AwsKmsSigner } from './crypto/aws-kms.js';

// Default ed25519 (backward compatible)
const signer = new LocalEd25519Signer(root);

// Local ECDSA P-384 (ISM compliant)
const p384Signer = new LocalEcdsaSigner(root, 'secp384r1');

// AWS KMS (government grade)
const kmsSigner = new AwsKmsSigner({
  region: 'us-east-1',
  keyId: 'arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012'
});

const result = await signer.sign(Buffer.from('data'));
console.log(result.algorithm, result.keyId);
```

## PKCS#11 Hardware Security Modules

`Pkcs11Signer` signs inside an on premises HSM (Thales Luna, Utimaco, Entrust nShield, AWS CloudHSM, YubiHSM 2, SoftHSM). It drives OpenSC `pkcs11-tool`, so ArchRig needs no native module and works with any vendor PKCS#11 library.

- The private key never leaves the HSM. ArchRig hashes the data (SHA-384 for P-384, SHA-256 for P-256) and the HSM signs the digest with `CKM_ECDSA`, which every HSM supports.
- The PIN is read from `ARCHRIG_PKCS11_PIN` (or the variable named by `--pkcs11-pin-env`) and passed as `env:NAME`, so it is never on the command line, in a file or in the ledger.
- Before a signature is returned it is checked against the HSM public key, so a wrong key, mechanism or format never reaches a checkpoint. A key on the wrong curve is refused.

```bash
export ARCHRIG_PKCS11_PIN=...   # from your secret store, never a file
archrig ledger pubkey --signer pkcs11 --pkcs11-module /opt/vendor/lib/libpkcs11.so \
  --pkcs11-token "Ledger" --pkcs11-key archrig-ledger > ledger-hsm.pub.pem
archrig ledger anchor --to /mnt/worm --signer pkcs11 --pkcs11-module /opt/vendor/lib/libpkcs11.so \
  --pkcs11-token "Ledger" --pkcs11-key archrig-ledger
archrig ledger verify --trusted-keys ledger-hsm.pub.pem
```

Options: `--pkcs11-slot n` or `--pkcs11-token label`, `--pkcs11-key label` or `--pkcs11-key-id hex`, `--pkcs11-curve p384|p256` (default p384), `--pkcs11-tool path`. Tests run against a real SoftHSM token in CI (`tests/crypto-pkcs11.test.ts`).

## Migration Path

Existing deployments use ed25519 and require no changes. To migrate to ASD approved algorithms:

1. Generate new ECDSA P-384 keys, provision an AWS KMS key, or create a P-384 key in your HSM
2. Add the new public key to trusted keys (distribute it to verifiers)
3. Configure ArchRig to use the new signer with --signer p384, --signer kms or --signer pkcs11
4. Write a new checkpoint with the new algorithm
5. Verification automatically detects and validates both old (ed25519) and new (ECDSA) signatures using the trusted keys set

Old checkpoints remain valid as long as their signing keys are in the trusted set. The ledger records the algorithm and key ID in each signature for future verification.
