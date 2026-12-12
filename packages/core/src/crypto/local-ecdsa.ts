// Local ECDSA signers for P-256 (prime256v1) and P-384 (secp384r1).
// ASD approved algorithms per ISM for government deployments.

import { generateKeyPairSync, createSign, createVerify, KeyObject, createPrivateKey, createPublicKey } from 'crypto';
import { existsSync, mkdirSync, writeFileSync, readFileSync, chmodSync } from 'fs';
import { join, dirname } from 'path';
import { Signer, SignatureResult, SignatureAlgorithm, Verifier } from './signer.js';
import { stateDir } from '../runtime/contracts.js';

type EcdsaCurve = 'prime256v1' | 'secp384r1';

function curveToAlgorithm(curve: EcdsaCurve): SignatureAlgorithm {
  return curve === 'prime256v1' ? 'ecdsa-p256-sha256' : 'ecdsa-p384-sha384';
}

function algorithmToHashAndCurve(algorithm: SignatureAlgorithm): { hash: string; curve: EcdsaCurve } {
  switch (algorithm) {
    case 'ecdsa-p256-sha256':
      return { hash: 'sha256', curve: 'prime256v1' };
    case 'ecdsa-p384-sha384':
      return { hash: 'sha384', curve: 'secp384r1' };
    default:
      throw new Error(`Unsupported ECDSA algorithm: ${algorithm}`);
  }
}

export class LocalEcdsaSigner implements Signer {
  algorithm: SignatureAlgorithm;
  keyId: string;
  private privateKeyPem: string;
  private hash: string;

  constructor(root: string, curve: 'prime256v1' | 'secp384r1', opts?: { keyId?: string; force?: boolean }) {
    this.algorithm = curveToAlgorithm(curve);
    this.keyId = opts?.keyId || `local-ecdsa-${curve}`;
    this.hash = algorithmToHashAndCurve(this.algorithm).hash;

    const keysDir = join(stateDir(root), 'keys');
    const keyFileName = `ecdsa-${curve}.pem`;
    const keyPath = join(keysDir, keyFileName);

    if (!existsSync(keyPath) || opts?.force) {
      // Generate keypair
      mkdirSync(keysDir, { recursive: true, mode: 0o700 });

      const { privateKey, publicKey } = generateKeyPairSync('ec', {
        namedCurve: curve,
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        publicKeyEncoding: { type: 'spki', format: 'pem' }
      });

      // wx: never follow a planted file or symlink when creating a new key.
      writeFileSync(keyPath, privateKey, { mode: 0o600, flag: opts?.force ? 'w' : 'wx' });
      writeFileSync(join(keysDir, `ecdsa-${curve}.pub.pem`), publicKey, { mode: 0o644 });
      chmodSync(keysDir, 0o700);
    }

    this.privateKeyPem = readFileSync(keyPath, 'utf-8');
  }

  async sign(data: Buffer): Promise<SignatureResult> {
    const signer = createSign(this.hash);
    signer.update(data);
    const signature = signer.sign({ key: this.privateKeyPem, format: 'pem' });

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

export class EcdsaVerifier implements Verifier {
  verify(data: Buffer, signature: Buffer, publicKeyPem: string, algorithm: SignatureAlgorithm): boolean {
    if (!algorithm.startsWith('ecdsa-')) {
      return false;
    }

    try {
      const { hash } = algorithmToHashAndCurve(algorithm);
      const verifier = createVerify(hash);
      verifier.update(data);
      return verifier.verify({ key: publicKeyPem, format: 'pem' }, signature);
    } catch {
      return false;
    }
  }
}
