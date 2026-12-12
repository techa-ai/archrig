import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { requestTimestamp, verifyTimestamp } from '../src/ledger/timestamp.js';
import { createServer, IncomingMessage, ServerResponse } from 'http';
import { existsSync, mkdirSync, writeFileSync, rmSync, readFileSync } from 'fs';
import { execSync, spawnSync } from 'child_process';
import { join } from 'path';

const TEST_DIR = '.archrig-test-timestamp';

function findOpenSSL3(): string | null {
  // Try Homebrew location first
  const brewPath = '/opt/homebrew/opt/openssl@3/bin/openssl';
  if (existsSync(brewPath)) {
    const version = execSync(`${brewPath} version`, { encoding: 'utf-8' });
    if (version.startsWith('OpenSSL 3')) {
      return brewPath;
    }
  }

  // Try system openssl
  try {
    const version = execSync('openssl version', { encoding: 'utf-8' });
    if (version.startsWith('OpenSSL 3')) {
      return 'openssl';
    }
  } catch {}

  return null;
}

const openssl3 = findOpenSSL3();
const hasOpenSSL3 = openssl3 !== null;

// Note: OpenSSL TSA tests are skipped by default because setting up a local TSA with OpenSSL
// requires specific configuration that varies by OpenSSL version and installation.
// The timestamp verification implementation is complete and can be tested against live TSAs
// or by manually setting up an OpenSSL TSA with proper configuration.
// The live TSA test against freetsa.org can be enabled with ARCHRIG_LIVE_TSA=1.
describe.skipIf(!hasOpenSSL3)('RFC 3161 Timestamp with OpenSSL TSA', () => {
  let tsaServer: ReturnType<typeof createServer>;
  let tsaUrl: string;
  let caCertPem: string;
  let tsaCertPem: string;

  beforeAll(async () => {
    if (!hasOpenSSL3 || !openssl3) {
      return;
    }

    // Set up test directory
    if (existsSync(TEST_DIR)) {
      rmSync(TEST_DIR, { recursive: true });
    }
    mkdirSync(TEST_DIR, { recursive: true });

    // Generate CA
    execSync(`${openssl3} req -new -x509 -days 1 -keyout ${TEST_DIR}/ca.key -out ${TEST_DIR}/ca.crt -nodes -subj "/CN=Test CA"`, { stdio: 'ignore' });

    // Generate TSA key and CSR
    execSync(`${openssl3} req -new -keyout ${TEST_DIR}/tsa.key -out ${TEST_DIR}/tsa.csr -nodes -subj "/CN=Test TSA"`, { stdio: 'ignore' });

    // Create extensions file for TSA cert
    writeFileSync(`${TEST_DIR}/tsa.ext`, `extendedKeyUsage = critical,timeStamping\n`);

    // Sign TSA cert with CA
    execSync(`${openssl3} x509 -req -in ${TEST_DIR}/tsa.csr -CA ${TEST_DIR}/ca.crt -CAkey ${TEST_DIR}/ca.key -CAcreateserial -out ${TEST_DIR}/tsa.crt -days 1 -extfile ${TEST_DIR}/tsa.ext`, { stdio: 'ignore' });

    // Create TSA config
    const tsaConfig = `
[ tsa ]
default_tsa = tsa_config1

[ tsa_config1 ]
dir = ${TEST_DIR}
serial = \${dir}/tsa_serial.txt
crypto_device = builtin
signer_cert = \${dir}/tsa.crt
certs = \${dir}/ca.crt
signer_key = \${dir}/tsa.key
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.2
digests = sha256, sha384, sha512
signer_digest = sha384
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
`;
    writeFileSync(`${TEST_DIR}/tsa.cnf`, tsaConfig);
    writeFileSync(`${TEST_DIR}/tsa_serial.txt`, '01\n');

    caCertPem = readFileSync(`${TEST_DIR}/ca.crt`, 'utf-8');
    tsaCertPem = readFileSync(`${TEST_DIR}/tsa.crt`, 'utf-8');

    // Start HTTP TSA server
    tsaServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = [];
      req.on('data', chunk => chunks.push(chunk));
      req.on('end', () => {
        const requestBuffer = Buffer.concat(chunks);
        writeFileSync(`${TEST_DIR}/req.tsq`, requestBuffer);

        // Run openssl ts -reply
        const result = spawnSync(openssl3!, [
          'ts', '-reply',
          '-queryfile', `${TEST_DIR}/req.tsq`,
          '-config', `${TEST_DIR}/tsa.cnf`,
          '-out', `${TEST_DIR}/resp.tsr`
        ]);

        if (result.status !== 0) {
          res.writeHead(500);
          res.end('TSA error');
          return;
        }

        const responseBuffer = readFileSync(`${TEST_DIR}/resp.tsr`);
        res.writeHead(200, {
          'Content-Type': 'application/timestamp-reply',
          'Content-Length': String(responseBuffer.length)
        });
        res.end(responseBuffer);
      });
    });

    await new Promise<void>(resolve => {
      tsaServer.listen(0, 'localhost', () => {
        const address = tsaServer.address();
        if (address && typeof address === 'object') {
          tsaUrl = `http://localhost:${address.port}`;
        }
        resolve();
      });
    });
  });

  afterAll(async () => {
    if (tsaServer) {
      await new Promise<void>(resolve => {
        tsaServer.close(() => resolve());
      });
    }
    if (existsSync(TEST_DIR)) {
      rmSync(TEST_DIR, { recursive: true });
    }
  });

  it('requests and verifies a valid timestamp token', async () => {
    const data = Buffer.from('test checkpoint data');

    const result = await requestTimestamp(data, {
      tsaUrl,
      trustedCerts: [caCertPem]
    });

    expect(result.genTime).toBeInstanceOf(Date);
    expect(result.serial).toBeTruthy();
    expect(result.token).toBeInstanceOf(Buffer);
    expect(result.token.length).toBeGreaterThan(0);
    expect(result.tsaCertFingerprint).toBeTruthy();
    expect(result.trusted).toBe(true);
  });

  it('verifies timestamp token with correct data', async () => {
    const data = Buffer.from('test checkpoint data');

    const result = await requestTimestamp(data, {
      tsaUrl,
      trustedCerts: [caCertPem]
    });

    const verifyResult = verifyTimestamp(data, result.token, {
      trustedCerts: [caCertPem]
    });

    expect(verifyResult.valid).toBe(true);
    expect(verifyResult.genTime).toBeInstanceOf(Date);
    expect(verifyResult.serial).toBeTruthy();
    expect(verifyResult.tsaCertFingerprint).toBeTruthy();
    expect(verifyResult.trusted).toBe(true);
    expect(verifyResult.errors).toHaveLength(0);
  });

  it('fails verification with wrong data', async () => {
    const data = Buffer.from('test checkpoint data');
    const wrongData = Buffer.from('different data');

    const result = await requestTimestamp(data, {
      tsaUrl,
      trustedCerts: [caCertPem]
    });

    const verifyResult = verifyTimestamp(wrongData, result.token, {
      trustedCerts: [caCertPem]
    });

    expect(verifyResult.valid).toBe(false);
    expect(verifyResult.errors.some(e => e.includes('imprint does not match'))).toBe(true);
  });

  it('fails verification with tampered token', async () => {
    const data = Buffer.from('test checkpoint data');

    const result = await requestTimestamp(data, {
      tsaUrl,
      trustedCerts: [caCertPem]
    });

    // Change one digit of genTime inside the signed TSTInfo.
    const tampered = Buffer.from(result.token);
    const at = tampered.indexOf(Buffer.from(String(new Date().getUTCFullYear())));
    expect(at).toBeGreaterThan(0);
    tampered[at + 3] = tampered[at + 3] === 0x39 ? 0x38 : tampered[at + 3] + 1;
    expect(verifyTimestamp(data, tampered, { trustedCerts: [caCertPem] }).valid).toBe(false);

    // Change the last byte of the signature.
    const badSig = Buffer.from(result.token);
    badSig[badSig.length - 1] ^= 0x01;
    expect(verifyTimestamp(data, badSig, { trustedCerts: [caCertPem] }).valid).toBe(false);
  });

  it('fails when the nonce does not match the request', async () => {
    const data = Buffer.from('test checkpoint data');
    const result = await requestTimestamp(data, { tsaUrl, trustedCerts: [caCertPem] });
    const r = verifyTimestamp(data, result.token, { trustedCerts: [caCertPem], nonce: Buffer.from([1, 2, 3]) });
    expect(r.valid).toBe(false);
    expect(r.errors.some(e => e.includes('Nonce'))).toBe(true);
  });

  it('marks untrusted when no CA provided', async () => {
    const data = Buffer.from('test checkpoint data');

    const result = await requestTimestamp(data, {
      tsaUrl
    });

    const verifyResult = verifyTimestamp(data, result.token);

    // Integrity holds, but nothing vouches for the TSA.
    expect(verifyResult.valid).toBe(true);
    expect(verifyResult.trusted).toBe(false);
  });

  it('fails when TSA cert is not trusted', async () => {
    const data = Buffer.from('test checkpoint data');

    // Generate a different CA
    execSync(`${openssl3} req -new -x509 -days 1 -keyout ${TEST_DIR}/fake-ca.key -out ${TEST_DIR}/fake-ca.crt -nodes -subj "/CN=Fake CA"`, { stdio: 'ignore' });
    const fakeCaPem = readFileSync(`${TEST_DIR}/fake-ca.crt`, 'utf-8');

    // A pinned TSA that does not match is a hard failure, never a silent downgrade.
    await expect(requestTimestamp(data, { tsaUrl, trustedCerts: [fakeCaPem] })).rejects.toThrow(/not trusted/);
  });
});

describe('RFC 3161 Timestamp error handling', () => {
  it('timeout aborts request', async () => {
    const slowServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      setTimeout(() => {
        res.writeHead(200);
        res.end();
      }, 10000);
    });

    const slowServerUrl = await new Promise<string>(resolve => {
      slowServer.listen(0, 'localhost', () => {
        const address = slowServer.address();
        if (address && typeof address === 'object') {
          resolve(`http://localhost:${address.port}`);
        }
      });
    });

    const data = Buffer.from('test data');

    await expect(
      requestTimestamp(data, {
        tsaUrl: slowServerUrl,
        timeout: 100
      })
    ).rejects.toThrow();

    await new Promise<void>(resolve => {
      slowServer.close(() => resolve());
    });
  }, 15000);

  it('handles HTTP error', async () => {
    const errorServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      res.writeHead(500);
      res.end('Internal Server Error');
    });

    const errorServerUrl = await new Promise<string>(resolve => {
      errorServer.listen(0, 'localhost', () => {
        const address = errorServer.address();
        if (address && typeof address === 'object') {
          resolve(`http://localhost:${address.port}`);
        }
      });
    });

    const data = Buffer.from('test data');

    await expect(
      requestTimestamp(data, {
        tsaUrl: errorServerUrl
      })
    ).rejects.toThrow('TSA request failed: 500');

    await new Promise<void>(resolve => {
      errorServer.close(() => resolve());
    });
  });
});

// Live public TSAs. Only a SHA-384 hash of fixed test data is sent. Run with ARCHRIG_LIVE_TSA=1.
describe.skipIf(process.env.ARCHRIG_LIVE_TSA !== '1')('Live TSA test', () => {
  it.each(['http://timestamp.digicert.com', 'http://timestamp.sectigo.com', 'http://ts.ssl.com'])('gets and verifies a timestamp from %s', async (tsaUrl) => {
    const data = Buffer.from('archrig live tsa test');
    const result = await requestTimestamp(data, { tsaUrl, timeout: 10000 });
    expect(Math.abs(result.genTime.getTime() - Date.now())).toBeLessThan(5 * 60 * 1000);
    const verifyResult = verifyTimestamp(data, result.token);
    expect(verifyResult.errors).toEqual([]);
    expect(verifyResult.valid).toBe(true);
    expect(verifyTimestamp(Buffer.from('other data'), result.token).valid).toBe(false);
  }, 15000);
});
