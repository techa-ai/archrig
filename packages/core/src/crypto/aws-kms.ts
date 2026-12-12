// AWS KMS signer using ECC_NIST_P384 with ECDSA_SHA_384.
// Implements AWS Signature Version 4 signing without heavy dependencies.

import { createHmac, createHash } from 'crypto';
import { Signer, SignatureResult } from './signer.js';

export interface KmsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface KmsConfig {
  region: string;
  keyId: string;
  credentials?: KmsCredentials | (() => Promise<KmsCredentials>);
  endpoint?: string;
}

function sha256(data: string | Buffer): Buffer {
  return createHash('sha256').update(data).digest();
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data).digest();
}

function buildCanonicalRequest(method: string, path: string, queryString: string, headers: Record<string, string>, payload: string): string {
  const sortedHeaders = Object.keys(headers).sort();
  const canonicalHeaders = sortedHeaders.map(k => `${k}:${headers[k]}\n`).join('');
  const signedHeaders = sortedHeaders.join(';');
  const payloadHash = sha256(payload).toString('hex');

  return `${method}\n${path}\n${queryString}\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
}

function buildStringToSign(timestamp: string, region: string, service: string, canonicalRequest: string): string {
  const dateStamp = timestamp.slice(0, 8);
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const requestHash = sha256(canonicalRequest).toString('hex');
  return `AWS4-HMAC-SHA256\n${timestamp}\n${credentialScope}\n${requestHash}`;
}

function deriveSigningKey(secret: string, dateStamp: string, region: string, service: string): Buffer {
  const kDate = hmacSha256(`AWS4${secret}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  return hmacSha256(kService, 'aws4_request');
}

function signV4(credentials: KmsCredentials, region: string, service: string, method: string, path: string, queryString: string, headers: Record<string, string>, payload: string): string {
  const timestamp = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = timestamp.slice(0, 8);

  headers['x-amz-date'] = timestamp;
  if (credentials.sessionToken) {
    headers['x-amz-security-token'] = credentials.sessionToken;
  }

  const canonicalRequest = buildCanonicalRequest(method, path, queryString, headers, payload);
  const stringToSign = buildStringToSign(timestamp, region, service, canonicalRequest);
  const signingKey = deriveSigningKey(credentials.secretAccessKey, dateStamp, region, service);
  const signature = hmacSha256(signingKey, stringToSign).toString('hex');

  const sortedHeaders = Object.keys(headers).sort().join(';');
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  return `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${credentialScope}, SignedHeaders=${sortedHeaders}, Signature=${signature}`;
}

export class AwsKmsSigner implements Signer {
  algorithm = 'ecdsa-p384-sha384' as const;
  keyId: string;
  private config: KmsConfig;

  constructor(config: KmsConfig) {
    this.config = config;
    this.keyId = config.keyId;
  }

  private async getCredentials(): Promise<KmsCredentials> {
    if (typeof this.config.credentials === 'function') {
      return await this.config.credentials();
    }
    if (this.config.credentials) {
      return this.config.credentials;
    }

    // Load from standard AWS environment variables
    const accessKeyId = process.env.AWS_ACCESS_KEY_ID;
    const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY;
    const sessionToken = process.env.AWS_SESSION_TOKEN;

    if (!accessKeyId || !secretAccessKey) {
      throw new Error('AWS credentials not found in config or environment');
    }

    return { accessKeyId, secretAccessKey, sessionToken };
  }

  async sign(data: Buffer): Promise<SignatureResult> {
    const credentials = await this.getCredentials();
    const endpoint = this.config.endpoint || `https://kms.${this.config.region}.amazonaws.com`;
    const host = new URL(endpoint).host;

    const payload = JSON.stringify({
      KeyId: this.keyId,
      Message: data.toString('base64'),
      MessageType: 'RAW',
      SigningAlgorithm: 'ECDSA_SHA_384'
    });

    const headers: Record<string, string> = {
      'content-type': 'application/x-amz-json-1.1',
      'host': host,
      'x-amz-target': 'TrentService.Sign'
    };

    const authHeader = signV4(credentials, this.config.region, 'kms', 'POST', '/', '', headers, payload);
    headers['authorization'] = authHeader;

    const response = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: payload
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`KMS Sign failed: ${response.status} ${errorText}`);
    }

    const result = await response.json() as { Signature: string };
    const signature = Buffer.from(result.Signature, 'base64');

    return {
      algorithm: this.algorithm,
      keyId: this.keyId,
      signature
    };
  }

  async publicKeyPem(): Promise<string> {
    const credentials = await this.getCredentials();
    const endpoint = this.config.endpoint || `https://kms.${this.config.region}.amazonaws.com`;
    const host = new URL(endpoint).host;

    const payload = JSON.stringify({
      KeyId: this.keyId
    });

    const headers: Record<string, string> = {
      'content-type': 'application/x-amz-json-1.1',
      'host': host,
      'x-amz-target': 'TrentService.GetPublicKey'
    };

    const authHeader = signV4(credentials, this.config.region, 'kms', 'POST', '/', '', headers, payload);
    headers['authorization'] = authHeader;

    const response = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: payload
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`KMS GetPublicKey failed: ${response.status} ${errorText}`);
    }

    const result = await response.json() as { PublicKey: string };
    const publicKeyDer = Buffer.from(result.PublicKey, 'base64');

    // Convert DER to PEM
    const base64Key = publicKeyDer.toString('base64');
    const pem = `-----BEGIN PUBLIC KEY-----\n${base64Key.match(/.{1,64}/g)?.join('\n')}\n-----END PUBLIC KEY-----\n`;
    return pem;
  }
}
