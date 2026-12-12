// PKCS#11 HSM signer for on premises hardware security modules.
// It drives OpenSC pkcs11-tool, so no native module is needed and any vendor library works:
// Thales Luna, Utimaco, Entrust nShield, AWS CloudHSM, YubiHSM 2, SoftHSM for testing.
// The private key never leaves the HSM. The PIN is read from an environment variable and handed
// to pkcs11-tool as env:<NAME>, so it never appears in the process list, a file or the ledger.

import { execFile } from 'child_process';
import { createHash, createPublicKey, createVerify } from 'crypto';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { Signer, SignatureResult, SignatureAlgorithm } from './signer.js';

export interface Pkcs11Config {
  /** Path to the vendor PKCS#11 library (.so, .dylib or .dll). */
  libraryPath: string;
  /** Slot number, or a token label. */
  slot?: number | string;
  /** Key label in the HSM (use keyId for a hex CKA_ID instead). */
  keyLabel?: string;
  /** Key id in hex. */
  keyId?: string;
  /** ecdsa-p384-sha384 (default) or ecdsa-p256-sha256. */
  algorithm?: Extract<SignatureAlgorithm, 'ecdsa-p256-sha256' | 'ecdsa-p384-sha384'>;
  /** Name of the environment variable that holds the user PIN. Default ARCHRIG_PKCS11_PIN. */
  pinEnv?: string;
  /** pkcs11-tool binary. Default pkcs11-tool on PATH. */
  tool?: string;
}

function run(tool: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(tool, args, { timeout: 30_000, maxBuffer: 1 << 20 }, (err, stdout, stderr) => {
      if (err) {
        const missing = (err as NodeJS.ErrnoException).code === 'ENOENT';
        reject(new Error(missing
          ? `${tool} not found. Install OpenSC (apt install opensc, brew install opensc) or set the tool path.`
          : `pkcs11-tool failed: ${String(stderr || err.message).trim().split('\n').slice(-2).join(' ')}`));
      } else resolve(stdout);
    });
  });
}

export class Pkcs11Signer implements Signer {
  algorithm: SignatureAlgorithm;
  keyId: string;
  private config: Pkcs11Config;
  private pubPem?: string;

  constructor(config: Pkcs11Config) {
    if (!config.libraryPath) throw new Error('PKCS#11 needs the vendor library path');
    if (!config.keyLabel && !config.keyId) throw new Error('PKCS#11 needs a key label or key id');
    this.config = config;
    this.algorithm = config.algorithm || 'ecdsa-p384-sha384';
    this.keyId = `pkcs11:${config.keyLabel ? config.keyLabel : 'id-' + config.keyId}`;
  }

  private hashName(): string {
    return this.algorithm === 'ecdsa-p256-sha256' ? 'sha256' : 'sha384';
  }

  private base(): string[] {
    const c = this.config;
    const a = ['--module', c.libraryPath];
    if (typeof c.slot === 'number') a.push('--slot', String(c.slot));
    else if (typeof c.slot === 'string' && c.slot) a.push('--token-label', c.slot);
    return a;
  }

  private key(): string[] {
    return this.config.keyLabel ? ['--label', this.config.keyLabel] : ['--id', this.config.keyId!];
  }

  async publicKeyPem(): Promise<string> {
    if (this.pubPem) return this.pubPem;
    const dir = mkdtempSync(join(tmpdir(), 'archrig-p11-'));
    try {
      const out = join(dir, 'pub.der');
      await run(this.config.tool || 'pkcs11-tool', [...this.base(), '--read-object', '--type', 'pubkey', ...this.key(), '--output-file', out]);
      const key = createPublicKey({ key: readFileSync(out), format: 'der', type: 'spki' });
      const curve = key.asymmetricKeyDetails?.namedCurve;
      const want = this.algorithm === 'ecdsa-p256-sha256' ? 'prime256v1' : 'secp384r1';
      if (key.asymmetricKeyType !== 'ec' || curve !== want) {
        throw new Error(`HSM key is ${key.asymmetricKeyType} ${curve ?? ''}, expected EC ${want} for ${this.algorithm}`);
      }
      this.pubPem = key.export({ type: 'spki', format: 'pem' }).toString();
      return this.pubPem;
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  async sign(data: Buffer): Promise<SignatureResult> {
    const pinEnv = this.config.pinEnv || 'ARCHRIG_PKCS11_PIN';
    if (!process.env[pinEnv]) throw new Error(`Set ${pinEnv} to the HSM user PIN`);
    const pub = await this.publicKeyPem();
    const dir = mkdtempSync(join(tmpdir(), 'archrig-p11-'));
    try {
      const inp = join(dir, 'digest.bin');
      const out = join(dir, 'sig.der');
      // CKM_ECDSA signs a digest, which every HSM supports; hashing here keeps it portable.
      writeFileSync(inp, createHash(this.hashName()).update(data).digest(), { mode: 0o600 });
      await run(this.config.tool || 'pkcs11-tool', [
        ...this.base(), '--login', '--pin', `env:${pinEnv}`, '--sign', '--mechanism', 'ECDSA',
        ...this.key(), '--input-file', inp, '--output-file', out, '--signature-format', 'openssl',
      ]);
      const signature = readFileSync(out);
      // Check before returning, so a wrong key, mechanism or format can never reach the ledger.
      if (!createVerify(this.hashName()).update(data).verify(pub, signature)) {
        throw new Error('HSM signature did not verify against the HSM public key');
      }
      return { algorithm: this.algorithm, keyId: this.keyId, signature };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}
