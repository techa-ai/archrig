import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { AwsKmsSigner } from '../src/crypto/aws-kms.js';
import { EcdsaVerifier } from '../src/crypto/local-ecdsa.js';
import { createServer, IncomingMessage, ServerResponse } from 'http';
import { createSign } from 'crypto';

describe('AWS KMS Signer', () => {
  let fakeKmsServer: ReturnType<typeof createServer>;
  let serverUrl: string;
  let testKeyPem: string;
  let testPublicKeyPem: string;

  beforeEach(async () => {
    // Generate a test P-384 keypair for the fake KMS
    const { generateKeyPairSync } = await import('crypto');
    const { privateKey, publicKey } = generateKeyPairSync('ec', {
      namedCurve: 'secp384r1',
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' }
    });
    testKeyPem = privateKey;
    testPublicKeyPem = publicKey;

    // Create fake KMS server
    fakeKmsServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      let body = '';
      req.on('data', chunk => { body += chunk.toString(); });
      req.on('end', () => {
        const data = JSON.parse(body);

        if (req.headers['x-amz-target'] === 'TrentService.Sign') {
          // Sign the message with our test key
          const message = Buffer.from(data.Message, 'base64');
          const signer = createSign('sha384');
          signer.update(message);
          const signature = signer.sign({ key: testKeyPem, format: 'pem' });

          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            Signature: signature.toString('base64'),
            KeyId: data.KeyId,
            SigningAlgorithm: 'ECDSA_SHA_384'
          }));
        } else if (req.headers['x-amz-target'] === 'TrentService.GetPublicKey') {
          // Return the public key
          const publicKeyDer = Buffer.from(
            testPublicKeyPem
              .replace(/-----BEGIN PUBLIC KEY-----/, '')
              .replace(/-----END PUBLIC KEY-----/, '')
              .replace(/\n/g, ''),
            'base64'
          );

          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            PublicKey: publicKeyDer.toString('base64'),
            KeyId: data.KeyId
          }));
        } else {
          res.writeHead(400);
          res.end(JSON.stringify({ message: 'Unknown target' }));
        }
      });
    });

    await new Promise<void>(resolve => {
      fakeKmsServer.listen(0, 'localhost', () => {
        const address = fakeKmsServer.address();
        if (address && typeof address === 'object') {
          serverUrl = `http://localhost:${address.port}`;
        }
        resolve();
      });
    });
  });

  afterEach(async () => {
    await new Promise<void>(resolve => {
      fakeKmsServer.close(() => resolve());
    });
  });

  it('signs data using KMS', async () => {
    const signer = new AwsKmsSigner({
      region: 'us-east-1',
      keyId: 'test-key-id',
      endpoint: serverUrl,
      credentials: {
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
      }
    });

    const data = Buffer.from('test data');
    const result = await signer.sign(data);

    expect(result.algorithm).toBe('ecdsa-p384-sha384');
    expect(result.keyId).toBe('test-key-id');
    expect(result.signature).toBeInstanceOf(Buffer);
    expect(result.signature.length).toBeGreaterThan(0);
  });

  it('retrieves public key from KMS', async () => {
    const signer = new AwsKmsSigner({
      region: 'us-east-1',
      keyId: 'test-key-id',
      endpoint: serverUrl,
      credentials: {
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
      }
    });

    const publicKey = await signer.publicKeyPem();

    expect(publicKey).toContain('-----BEGIN PUBLIC KEY-----');
    expect(publicKey).toContain('-----END PUBLIC KEY-----');
  });

  it('KMS signature can be verified', async () => {
    const signer = new AwsKmsSigner({
      region: 'us-east-1',
      keyId: 'test-key-id',
      endpoint: serverUrl,
      credentials: {
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
      }
    });

    const data = Buffer.from('test data');
    const result = await signer.sign(data);
    const publicKey = await signer.publicKeyPem();

    const verifier = new EcdsaVerifier();
    const valid = verifier.verify(data, result.signature, publicKey, 'ecdsa-p384-sha384');

    expect(valid).toBe(true);
  });

  it('supports session token', async () => {
    const signer = new AwsKmsSigner({
      region: 'us-east-1',
      keyId: 'test-key-id',
      endpoint: serverUrl,
      credentials: {
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        sessionToken: 'SESSION_TOKEN'
      }
    });

    const data = Buffer.from('test data');
    const result = await signer.sign(data);

    expect(result.signature).toBeInstanceOf(Buffer);
  });

  it('supports async credential provider', async () => {
    const signer = new AwsKmsSigner({
      region: 'us-east-1',
      keyId: 'test-key-id',
      endpoint: serverUrl,
      credentials: async () => ({
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
      })
    });

    const data = Buffer.from('test data');
    const result = await signer.sign(data);

    expect(result.signature).toBeInstanceOf(Buffer);
  });

  it('throws when credentials are missing', async () => {
    // Clear environment variables
    const originalAccessKey = process.env.AWS_ACCESS_KEY_ID;
    const originalSecretKey = process.env.AWS_SECRET_ACCESS_KEY;
    delete process.env.AWS_ACCESS_KEY_ID;
    delete process.env.AWS_SECRET_ACCESS_KEY;

    const signer = new AwsKmsSigner({
      region: 'us-east-1',
      keyId: 'test-key-id',
      endpoint: serverUrl
    });

    const data = Buffer.from('test data');

    await expect(signer.sign(data)).rejects.toThrow('AWS credentials not found');

    // Restore environment
    if (originalAccessKey) process.env.AWS_ACCESS_KEY_ID = originalAccessKey;
    if (originalSecretKey) process.env.AWS_SECRET_ACCESS_KEY = originalSecretKey;
  });

  it('uses environment credentials when available', async () => {
    // Set environment variables
    process.env.AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';
    process.env.AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';

    const signer = new AwsKmsSigner({
      region: 'us-east-1',
      keyId: 'test-key-id',
      endpoint: serverUrl
    });

    const data = Buffer.from('test data');
    const result = await signer.sign(data);

    expect(result.signature).toBeInstanceOf(Buffer);

    // Clean up
    delete process.env.AWS_ACCESS_KEY_ID;
    delete process.env.AWS_SECRET_ACCESS_KEY;
  });
});
