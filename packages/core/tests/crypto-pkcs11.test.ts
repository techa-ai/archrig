// PKCS#11 HSM signer. Two layers:
// 1. Always: a stand in pkcs11-tool (shell + openssl) proves the arguments, PIN handling,
//    curve checks and the self check that refuses a bad signature.
// 2. When softhsm2-util and pkcs11-tool are installed (CI installs them): a real SoftHSM token
//    signs a ledger checkpoint and the checkpoint verifies against the HSM public key only.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { execFileSync } from 'child_process';
import { mkdtempSync, rmSync, writeFileSync, readFileSync, chmodSync, existsSync, mkdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { generateKeyPairSync } from 'crypto';
import { Pkcs11Signer } from '../src/crypto/pkcs11.js';
import { verifySignature } from '../src/crypto/verify.js';
import { writeCheckpoint, verifyAgainstCheckpoints } from '../src/ledger/anchor.js';
import { AuditLedger } from '../src/ledger/index.js';

const has = (bin: string) => { try { execFileSync('which', [bin], { stdio: 'ignore' }); return true; } catch { return false; } };

function fakeTool(dir: string, curve: 'secp384r1' | 'prime256v1', mode: 'ok' | 'garbage' = 'ok'): string {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: curve });
  writeFileSync(join(dir, 'key.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }));
  writeFileSync(join(dir, 'pub.der'), publicKey.export({ type: 'spki', format: 'der' }));
  const tool = join(dir, 'pkcs11-tool');
  writeFileSync(tool, `#!/bin/sh
echo "$@" >> "${dir}/argv.log"
IN=""; OUT=""; SIGN=0; READ=0; PIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --input-file) IN="$2"; shift ;;
    --output-file) OUT="$2"; shift ;;
    --pin) PIN="$2"; shift ;;
    --sign) SIGN=1 ;;
    --read-object) READ=1 ;;
  esac
  shift
done
if [ $READ = 1 ]; then cp "${dir}/pub.der" "$OUT"; exit 0; fi
if [ $SIGN = 1 ]; then
  VAR=\${PIN#env:}; eval "VAL=\\$$VAR"
  [ "$VAL" = "1234" ] || { echo "CKR_PIN_INCORRECT" >&2; exit 1; }
  ${mode === 'garbage' ? 'printf "not a signature" > "$OUT"' : 'openssl pkeyutl -sign -inkey "' + dir + '/key.pem" -in "$IN" -out "$OUT"'}
  exit 0
fi
exit 1
`);
  chmodSync(tool, 0o755);
  return tool;
}

describe('PKCS#11 signer with a stand in pkcs11-tool', () => {
  let dir: string;
  const saved = process.env.ARCHRIG_PKCS11_PIN;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'archrig-p11t-')); process.env.ARCHRIG_PKCS11_PIN = '1234'; });
  afterEach(() => { rmSync(dir, { recursive: true, force: true }); if (saved === undefined) delete process.env.ARCHRIG_PKCS11_PIN; else process.env.ARCHRIG_PKCS11_PIN = saved; });

  it('signs P-384 inside the HSM and the signature verifies', async () => {
    const tool = fakeTool(dir, 'secp384r1');
    const s = new Pkcs11Signer({ libraryPath: '/usr/lib/vendor.so', slot: 0, keyLabel: 'archrig-ledger', tool });
    const data = Buffer.from('checkpoint body');
    const r = await s.sign(data);
    expect(r.algorithm).toBe('ecdsa-p384-sha384');
    expect(r.keyId).toBe('pkcs11:archrig-ledger');
    expect(verifySignature(data, r.signature, await s.publicKeyPem(), 'ecdsa-p384-sha384')).toBe(true);
    const argv = readFileSync(join(dir, 'argv.log'), 'utf-8');
    expect(argv).toContain('--module /usr/lib/vendor.so --slot 0');
    expect(argv).toContain('--mechanism ECDSA');
    expect(argv).toContain('--pin env:ARCHRIG_PKCS11_PIN');
    expect(argv).not.toContain('1234'); // the PIN never reaches the command line
  });

  it('uses a token label and key id when given', async () => {
    const tool = fakeTool(dir, 'prime256v1');
    const s = new Pkcs11Signer({ libraryPath: 'lib.so', slot: 'Ledger Token', keyId: '01', algorithm: 'ecdsa-p256-sha256', tool });
    await s.sign(Buffer.from('x'));
    const argv = readFileSync(join(dir, 'argv.log'), 'utf-8');
    expect(argv).toContain('--token-label Ledger Token');
    expect(argv).toContain('--id 01');
  });

  it('refuses to sign without a PIN in the environment', async () => {
    delete process.env.ARCHRIG_PKCS11_PIN;
    const s = new Pkcs11Signer({ libraryPath: 'lib.so', keyLabel: 'k', tool: fakeTool(dir, 'secp384r1') });
    await expect(s.sign(Buffer.from('x'))).rejects.toThrow(/Set ARCHRIG_PKCS11_PIN/);
  });

  it('reports a wrong PIN from the HSM', async () => {
    process.env.ARCHRIG_PKCS11_PIN = '9999';
    const s = new Pkcs11Signer({ libraryPath: 'lib.so', keyLabel: 'k', tool: fakeTool(dir, 'secp384r1') });
    await expect(s.sign(Buffer.from('x'))).rejects.toThrow(/CKR_PIN_INCORRECT/);
  });

  it('refuses a key on the wrong curve', async () => {
    const s = new Pkcs11Signer({ libraryPath: 'lib.so', keyLabel: 'k', tool: fakeTool(dir, 'prime256v1') });
    await expect(s.publicKeyPem()).rejects.toThrow(/expected EC secp384r1/);
  });

  it('never returns a signature that does not verify', async () => {
    const s = new Pkcs11Signer({ libraryPath: 'lib.so', keyLabel: 'k', tool: fakeTool(dir, 'secp384r1', 'garbage') });
    await expect(s.sign(Buffer.from('x'))).rejects.toThrow(/did not verify/);
  });

  it('says how to install OpenSC when pkcs11-tool is missing', async () => {
    const s = new Pkcs11Signer({ libraryPath: 'lib.so', keyLabel: 'k', tool: join(dir, 'no-such-tool') });
    await expect(s.publicKeyPem()).rejects.toThrow(/Install OpenSC/);
  });

  it('needs a library and a key', () => {
    expect(() => new Pkcs11Signer({ libraryPath: '', keyLabel: 'k' })).toThrow(/library/);
    expect(() => new Pkcs11Signer({ libraryPath: 'lib.so' })).toThrow(/key label or key id/);
  });

  it('anchors the ledger and the checkpoint verifies against the HSM key only', async () => {
    const root = join(dir, 'repo');
    mkdirSync(join(root, '.archrig'), { recursive: true });
    const ledgerPath = join(root, '.archrig', 'ledger.jsonl');
    new AuditLedger(ledgerPath).append('test_event', { n: 1 });
    const s = new Pkcs11Signer({ libraryPath: 'lib.so', keyLabel: 'archrig-ledger', tool: fakeTool(dir, 'secp384r1') });
    await writeCheckpoint(root, { org: 't', ledgerPath, signer: s });
    const ok = verifyAgainstCheckpoints(root, { ledgerPath, trustedKeys: [await s.publicKeyPem()] });
    expect(ok.errors).toEqual([]);
    expect(ok.valid).toBe(true);
  });
});

// Real SoftHSM token. Runs in CI (which installs softhsm2 and opensc); skipped where they are absent.
const softhsmLib = ['/usr/lib/softhsm/libsofthsm2.so', '/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so', '/opt/homebrew/lib/softhsm/libsofthsm2.so', '/usr/local/lib/softhsm/libsofthsm2.so'].find(existsSync);
const realHsm = !!softhsmLib && has('softhsm2-util') && has('pkcs11-tool');

it.runIf(!!process.env.ARCHRIG_REQUIRE_SOFTHSM)('CI has SoftHSM and OpenSC installed, so the real HSM test cannot be skipped', () => {
  expect({ softhsmLib, softhsm2util: has('softhsm2-util'), pkcs11tool: has('pkcs11-tool') }).toMatchObject({ softhsm2util: true, pkcs11tool: true });
  expect(softhsmLib).toBeTruthy();
});

describe.skipIf(!realHsm)('PKCS#11 signer against a real SoftHSM token', () => {
  let dir: string;
  const saved = { conf: process.env.SOFTHSM2_CONF, pin: process.env.ARCHRIG_PKCS11_PIN };
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'archrig-softhsm-'));
    mkdirSync(join(dir, 'tokens'));
    writeFileSync(join(dir, 'softhsm2.conf'), `directories.tokendir = ${join(dir, 'tokens')}\nobjectstore.backend = file\n`);
    process.env.SOFTHSM2_CONF = join(dir, 'softhsm2.conf');
    process.env.ARCHRIG_PKCS11_PIN = '246810';
    const env = { ...process.env };
    execFileSync('softhsm2-util', ['--init-token', '--free', '--label', 'archrig', '--pin', '246810', '--so-pin', '13579'], { env, stdio: 'ignore' });
    execFileSync('pkcs11-tool', ['--module', softhsmLib!, '--token-label', 'archrig', '--login', '--pin', '246810',
      '--keypairgen', '--key-type', 'EC:secp384r1', '--label', 'archrig-ledger', '--id', '01'], { env, stdio: 'ignore' });
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    for (const [k, v] of [['SOFTHSM2_CONF', saved.conf], ['ARCHRIG_PKCS11_PIN', saved.pin]] as const) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  });

  it('signs a checkpoint with a key that never leaves the token', async () => {
    const root = join(dir, 'repo');
    mkdirSync(join(root, '.archrig'), { recursive: true });
    const ledgerPath = join(root, '.archrig', 'ledger.jsonl');
    new AuditLedger(ledgerPath).append('test_event', { n: 1 });
    const s = new Pkcs11Signer({ libraryPath: softhsmLib!, slot: 'archrig', keyLabel: 'archrig-ledger' });
    await writeCheckpoint(root, { org: 't', ledgerPath, signer: s });
    const r = verifyAgainstCheckpoints(root, { ledgerPath, trustedKeys: [await s.publicKeyPem()] });
    expect(r.errors).toEqual([]);
    expect(r.valid).toBe(true);
  }, 30_000);
});
