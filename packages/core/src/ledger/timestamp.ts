// RFC 3161 trusted timestamp client for ledger checkpoints.
// Provides verifiable proof of checkpoint existence at a specific time.

import { createHash, randomBytes, verify as cryptoVerify, X509Certificate, createPublicKey } from 'crypto';

// OIDs
const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_TST_INFO = '1.2.840.113549.1.9.16.1.4';
const OID_CONTENT_TYPE = '1.2.840.113549.1.9.3';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
const OID_SHA384 = '2.16.840.1.101.3.4.2.2';
const OID_SHA512 = '2.16.840.1.101.3.4.2.3';
const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
const OID_SHA256_WITH_RSA = '1.2.840.113549.1.1.11';
const OID_SHA384_WITH_RSA = '1.2.840.113549.1.1.12';
const OID_SHA512_WITH_RSA = '1.2.840.113549.1.1.13';
const OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
const OID_ECDSA_WITH_SHA384 = '1.2.840.10045.4.3.3';
const OID_ECDSA_WITH_SHA512 = '1.2.840.10045.4.3.4';
const OID_RSA_SSA_PSS = '1.2.840.113549.1.1.10';
const OID_TIME_STAMPING = '1.3.6.1.5.5.7.3.8';

/** DER parser for RFC 3161 structures. */
class DerReader {
  private pos = 0;

  constructor(private buffer: Buffer) {}

  readTag(): { tag: number; constructed: boolean; cls: number } {
    const byte = this.buffer[this.pos++];
    return {
      tag: byte & 0x1f,
      constructed: (byte & 0x20) !== 0,
      cls: (byte & 0xc0) >> 6
    };
  }

  readLength(): number {
    const first = this.buffer[this.pos++];
    if (first < 128) return first;

    const numBytes = first & 0x7f;
    let length = 0;
    for (let i = 0; i < numBytes; i++) {
      length = (length << 8) | this.buffer[this.pos++];
    }
    return length;
  }

  readBytes(length: number): Buffer {
    const result = this.buffer.subarray(this.pos, this.pos + length);
    this.pos += length;
    return result;
  }

  readSequence(): { start: number; end: number; content: Buffer } {
    const tag = this.readTag();
    if (tag.tag !== 0x10 || !tag.constructed) {
      throw new Error(`Expected SEQUENCE, got tag ${tag.tag}`);
    }
    const length = this.readLength();
    const start = this.pos;
    const content = this.readBytes(length);
    return { start, end: this.pos, content };
  }

  readInteger(): Buffer {
    const tag = this.readTag();
    if (tag.tag !== 0x02) throw new Error(`Expected INTEGER, got tag ${tag.tag}`);
    const length = this.readLength();
    return this.readBytes(length);
  }

  readOctetString(): Buffer {
    const tag = this.readTag();
    if (tag.tag !== 0x04) throw new Error(`Expected OCTET STRING, got tag ${tag.tag}`);
    const length = this.readLength();
    return this.readBytes(length);
  }

  readOid(): string {
    const tag = this.readTag();
    if (tag.tag !== 0x06) throw new Error(`Expected OID, got tag ${tag.tag}`);
    const length = this.readLength();
    const bytes = this.readBytes(length);

    const parts: number[] = [];
    parts.push(Math.floor(bytes[0] / 40));
    parts.push(bytes[0] % 40);

    let i = 1;
    while (i < bytes.length) {
      let value = 0;
      while (i < bytes.length) {
        const byte = bytes[i++];
        value = (value << 7) | (byte & 0x7f);
        if (!(byte & 0x80)) break;
      }
      parts.push(value);
    }

    return parts.join('.');
  }

  readUtf8String(): string {
    const tag = this.readTag();
    if (tag.tag !== 0x0c) throw new Error(`Expected UTF8String, got tag ${tag.tag}`);
    const length = this.readLength();
    return this.readBytes(length).toString('utf-8');
  }

  readGeneralizedTime(): Date {
    const tag = this.readTag();
    if (tag.tag !== 0x18) throw new Error(`Expected GeneralizedTime, got tag ${tag.tag}`);
    const length = this.readLength();
    const str = this.readBytes(length).toString('ascii');

    // Parse GeneralizedTime: YYYYMMDDHHmmss[.fff][Z]
    const year = parseInt(str.slice(0, 4), 10);
    const month = parseInt(str.slice(4, 6), 10) - 1;
    const day = parseInt(str.slice(6, 8), 10);
    const hour = parseInt(str.slice(8, 10), 10);
    const minute = parseInt(str.slice(10, 12), 10);
    const second = parseInt(str.slice(12, 14), 10);

    let ms = 0;
    let pos = 14;
    if (str[pos] === '.') {
      pos++;
      let fracStr = '';
      while (pos < str.length && str[pos] >= '0' && str[pos] <= '9') {
        fracStr += str[pos++];
      }
      ms = parseInt(fracStr.padEnd(3, '0').slice(0, 3), 10);
    }

    return new Date(Date.UTC(year, month, day, hour, minute, second, ms));
  }

  readExplicit(expectedTag: number): Buffer {
    const tag = this.readTag();
    if (tag.tag !== expectedTag || !tag.constructed || tag.cls !== 2) {
      throw new Error(`Expected explicit tag [${expectedTag}], got tag ${tag.tag}`);
    }
    const length = this.readLength();
    return this.readBytes(length);
  }

  readImplicit(expectedTag: number): { start: number; end: number; content: Buffer } {
    const tag = this.readTag();
    if (tag.tag !== expectedTag || tag.cls !== 2) {
      throw new Error(`Expected implicit tag [${expectedTag}], got tag ${tag.tag}`);
    }
    const length = this.readLength();
    const start = this.pos;
    const content = this.readBytes(length);
    return { start, end: this.pos, content };
  }

  peek(): { tag: number; constructed: boolean; cls: number } | null {
    if (this.pos >= this.buffer.length) return null;
    const saved = this.pos;
    const result = this.readTag();
    this.pos = saved;
    return result;
  }

  skip(length: number): void {
    this.pos += length;
  }

  get position(): number {
    return this.pos;
  }

  set position(val: number) {
    this.pos = val;
  }

  get remaining(): number {
    return this.buffer.length - this.pos;
  }
}

/** DER encoder for TimeStampReq. */
class DerWriter {
  private buffer: number[] = [];

  writeSequence(fn: () => void): void {
    const inner = new DerWriter();
    fn.call(inner);
    const bytes = inner.toArray();
    this.writeTag(0x30, bytes);
  }

  writeInteger(value: Buffer): void {
    this.writeTag(0x02, Array.from(value));
  }

  writeOctetString(data: Buffer): void {
    this.writeTag(0x04, Array.from(data));
  }

  writeOid(oid: string): void {
    const parts = oid.split('.').map(Number);
    const bytes: number[] = [];

    bytes.push(40 * parts[0] + parts[1]);

    for (let i = 2; i < parts.length; i++) {
      let value = parts[i];
      if (value < 128) {
        bytes.push(value);
      } else {
        const encoded: number[] = [];
        while (value > 0) {
          encoded.unshift((value & 0x7f) | (encoded.length > 0 ? 0x80 : 0));
          value >>= 7;
        }
        bytes.push(...encoded);
      }
    }

    this.writeTag(0x06, bytes);
  }

  writeBoolean(value: boolean): void {
    this.writeTag(0x01, [value ? 0xff : 0x00]);
  }

  private writeTag(tag: number, data: number[]): void {
    this.buffer.push(tag);
    this.writeLength(data.length);
    this.buffer.push(...data);
  }

  private writeLength(length: number): void {
    if (length < 128) {
      this.buffer.push(length);
    } else {
      const bytes: number[] = [];
      let n = length;
      while (n > 0) {
        bytes.unshift(n & 0xff);
        n >>= 8;
      }
      this.buffer.push(0x80 | bytes.length);
      this.buffer.push(...bytes);
    }
  }

  toArray(): number[] {
    return this.buffer;
  }

  toBuffer(): Buffer {
    return Buffer.from(this.buffer);
  }
}

export interface TimestampConfig {
  tsaUrl: string;
  timeout?: number;
  trustedCerts?: string[];
}

export interface TimestampResult {
  genTime: Date;
  serial: string;
  token: Buffer;
  tsaCertFingerprint: string;
  trusted: boolean;
}

export interface VerifyResult {
  valid: boolean;
  genTime?: Date;
  serial?: string;
  tsaCertFingerprint?: string;
  trusted?: boolean;
  errors: string[];
}

function oidToHashName(oid: string): string | null {
  switch (oid) {
    case OID_SHA256: return 'sha256';
    case OID_SHA384: return 'sha384';
    case OID_SHA512: return 'sha512';
    default: return null;
  }
}

function sigAlgOidToHashName(oid: string): string | null {
  switch (oid) {
    case OID_RSA_ENCRYPTION:
    case OID_SHA256_WITH_RSA:
    case OID_ECDSA_WITH_SHA256:
      return 'sha256';
    case OID_SHA384_WITH_RSA:
    case OID_ECDSA_WITH_SHA384:
      return 'sha384';
    case OID_SHA512_WITH_RSA:
    case OID_ECDSA_WITH_SHA512:
      return 'sha512';
    default:
      return null;
  }
}

function buildTimeStampReq(messageHash: Buffer, nonce: Buffer): Buffer {
  const writer = new DerWriter();

  writer.writeSequence(function(this: DerWriter) {
    // Version
    this.writeInteger(Buffer.from([1]));

    // MessageImprint
    this.writeSequence(function(this: DerWriter) {
      // AlgorithmIdentifier for SHA-384
      this.writeSequence(function(this: DerWriter) {
        this.writeOid(OID_SHA384);
      });
      this.writeOctetString(messageHash);
    });

    // Nonce
    this.writeInteger(nonce);

    // CertReq
    this.writeBoolean(true);
  });

  return writer.toBuffer();
}

// Generic DER walker used for verification. Each node keeps its full encoding, so signed
// structures can be re-hashed byte for byte.
interface Der { tag: number; start: number; hdr: number; len: number; end: number; buf: Buffer }

function derAt(buf: Buffer, pos: number): Der {
  if (pos + 2 > buf.length) throw new Error('DER truncated');
  const tag = buf[pos];
  if ((tag & 0x1f) === 0x1f) throw new Error('DER high tag numbers are not supported');
  let len = buf[pos + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('DER length form not supported');
    if (pos + 2 + n > buf.length) throw new Error('DER truncated');
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + buf[pos + 2 + k];
    hdr = 2 + n;
  }
  const end = pos + hdr + len;
  if (end > buf.length) throw new Error('DER length runs past the end');
  return { tag, start: pos, hdr, len, end, buf };
}

function kids(n: Der): Der[] {
  const out: Der[] = [];
  let p = n.start + n.hdr;
  while (p < n.end) {
    const c = derAt(n.buf, p);
    out.push(c);
    p = c.end;
  }
  if (p !== n.end) throw new Error('DER children do not fill their parent');
  return out;
}

const body = (n: Der) => n.buf.subarray(n.start + n.hdr, n.end);
const whole = (n: Der) => n.buf.subarray(n.start, n.end);

function expectTag(n: Der | undefined, tag: number, what: string): Der {
  if (!n || n.tag !== tag) throw new Error(`Malformed ${what}`);
  return n;
}

function oidString(n: Der): string {
  const b = body(expectTag(n, 0x06, 'object identifier'));
  const parts: number[] = [];
  let v = 0;
  for (let k = 0; k < b.length; k++) {
    v = v * 128 + (b[k] & 0x7f);
    if (!(b[k] & 0x80)) {
      if (parts.length === 0) {
        const first = v < 80 ? Math.floor(v / 40) : 2;
        parts.push(first, v - first * 40);
      } else parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

/** Unsigned big integer bytes, without leading zero bytes. */
function uintBytes(b: Buffer): Buffer {
  let k = 0;
  while (k < b.length - 1 && b[k] === 0) k++;
  return b.subarray(k);
}

function parseGeneralizedTime(n: Der): Date {
  const t = body(expectTag(n, 0x18, 'genTime')).toString('ascii');
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(t);
  if (!m) throw new Error(`Unsupported genTime ${t}`);
  const ms = m[7] ? Number(m[7].slice(0, 3).padEnd(3, '0')) : 0;
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], ms));
}

/** Find the TimeStampToken (ContentInfo) in a TimeStampResp, or accept a bare token. */
function locateToken(der: Buffer): { token: Der; status: number } {
  const top = expectTag(derAt(der, 0), 0x30, 'timestamp');
  if (top.end !== der.length) throw new Error('Trailing bytes after the timestamp');
  const c = kids(top);
  // A bare ContentInfo starts with an OID; a TimeStampResp starts with PKIStatusInfo.
  if (c[0]?.tag === 0x06) return { token: top, status: 0 };
  const statusInfo = kids(expectTag(c[0], 0x30, 'PKIStatusInfo'));
  const status = Number(BigInt('0x' + (body(expectTag(statusInfo[0], 0x02, 'status')).toString('hex') || '0')));
  if (status !== 0 && status !== 1) return { token: top, status };
  return { token: expectTag(c[1], 0x30, 'TimeStampToken'), status };
}

/** Request a trusted timestamp for the given data. */
export async function requestTimestamp(data: Buffer, config: TimestampConfig): Promise<TimestampResult> {
  const messageHash = createHash('sha384').update(data).digest();
  // 8 random bytes with the top bit clear, so the INTEGER is positive.
  const nonce = randomBytes(8);
  nonce[0] &= 0x7f;
  if (nonce[0] === 0) nonce[0] = 1;
  const request = buildTimeStampReq(messageHash, nonce);

  const response = await fetch(config.tsaUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/timestamp-query' },
    body: request,
    redirect: 'error',
    signal: AbortSignal.timeout(config.timeout ?? 15_000),
  });
  if (!response.ok) throw new Error(`TSA request failed: ${response.status} ${response.statusText}`);
  const responseBuffer = Buffer.from(await response.arrayBuffer());

  const result = verifyTimestamp(data, responseBuffer, { nonce, trustedCerts: config.trustedCerts });
  if (!result.valid) throw new Error(`Timestamp verification failed: ${result.errors.join('; ')}`);
  const token = Buffer.from(whole(locateToken(responseBuffer).token));
  return { genTime: result.genTime!, serial: result.serial!, token, tsaCertFingerprint: result.tsaCertFingerprint!, trusted: !!result.trusted };
}

/**
 * Verify an RFC 3161 timestamp over data. tokenDer may be a full TimeStampResp or the stored
 * TimeStampToken. Checks: status, content types, message imprint, nonce (when given), the
 * messageDigest and contentType signed attributes, the CMS signature with the TSA certificate,
 * the timeStamping key usage, certificate validity at genTime, and (when trustedCerts is given)
 * that the TSA certificate is one of them or directly issued by one.
 */
export function verifyTimestamp(data: Buffer, tokenDer: Buffer, opts?: { nonce?: Buffer; trustedCerts?: string[] }): VerifyResult {
  const errors: string[] = [];
  try {
    const { token, status } = locateToken(tokenDer);
    if (status !== 0 && status !== 1) return { valid: false, errors: [`TSA returned status ${status}`] };

    const ci = kids(token);
    if (oidString(ci[0]) !== OID_SIGNED_DATA) return { valid: false, errors: ['Token is not CMS SignedData'] };
    const sd = kids(expectTag(kids(expectTag(ci[1], 0xa0, 'SignedData wrapper'))[0], 0x30, 'SignedData'));
    // SignedData: version, digestAlgorithms SET, encapContentInfo, [0] certificates?, [1] crls?, signerInfos SET
    expectTag(sd[0], 0x02, 'SignedData version');
    expectTag(sd[1], 0x31, 'digestAlgorithms');
    const encap = kids(expectTag(sd[2], 0x30, 'encapContentInfo'));
    if (oidString(encap[0]) !== OID_TST_INFO) return { valid: false, errors: ['Content is not TSTInfo'] };
    const eContent = body(expectTag(kids(expectTag(encap[1], 0xa0, 'eContent wrapper'))[0], 0x04, 'eContent'));
    let idx = 3;
    const certs: X509Certificate[] = [];
    if (sd[idx]?.tag === 0xa0) {
      for (const c of kids(sd[idx])) if (c.tag === 0x30) certs.push(new X509Certificate(Buffer.from(whole(c))));
      idx++;
    }
    if (sd[idx]?.tag === 0xa1) idx++;
    const signerInfos = kids(expectTag(sd[idx], 0x31, 'signerInfos'));
    if (signerInfos.length !== 1) return { valid: false, errors: ['Expected exactly one SignerInfo'] };

    // TSTInfo
    const tst = kids(expectTag(derAt(eContent, 0), 0x30, 'TSTInfo'));
    const imprint = kids(expectTag(tst[2], 0x30, 'messageImprint'));
    const imprintAlg = oidString(kids(expectTag(imprint[0], 0x30, 'imprint algorithm'))[0]);
    const imprintHash = oidToHashName(imprintAlg);
    if (!imprintHash || imprintHash === 'sha512') errors.push(`Unsupported imprint hash ${imprintAlg}`);
    else if (!createHash(imprintHash).update(data).digest().equals(body(expectTag(imprint[1], 0x04, 'hashedMessage')))) {
      errors.push('Message imprint does not match the data');
    }
    const serial = body(expectTag(tst[3], 0x02, 'serialNumber')).toString('hex');
    const genTime = parseGeneralizedTime(tst[4]);
    let tokenNonce: Buffer | undefined;
    for (const f of tst.slice(5)) if (f.tag === 0x02) tokenNonce = body(f);
    if (opts?.nonce) {
      if (!tokenNonce) errors.push('Token has no nonce');
      else if (!uintBytes(tokenNonce).equals(uintBytes(opts.nonce))) errors.push('Nonce does not match the request');
    }

    // SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature
    const si = kids(signerInfos[0]);
    const sid = si[1];
    const digestName = oidToHashName(oidString(kids(expectTag(si[2], 0x30, 'digestAlgorithm'))[0]));
    if (!digestName) return { valid: false, errors: [...errors, 'Unsupported SignerInfo digest'] };
    const attrsNode = expectTag(si[3], 0xa0, 'signedAttrs');
    const sigAlgOid = oidString(kids(expectTag(si[4], 0x30, 'signatureAlgorithm'))[0]);
    const signature = body(expectTag(si[5], 0x04, 'signature'));
    if (sigAlgOid === OID_RSA_SSA_PSS) return { valid: false, errors: [...errors, 'RSA-PSS TSA signatures are unsupported'] };

    let sawDigest = false;
    let sawType = false;
    for (const attr of kids(attrsNode)) {
      const a = kids(attr);
      const type = oidString(a[0]);
      const values = kids(expectTag(a[1], 0x31, 'attribute values'));
      if (type === OID_MESSAGE_DIGEST) {
        sawDigest = true;
        if (!createHash(digestName).update(eContent).digest().equals(body(expectTag(values[0], 0x04, 'messageDigest')))) {
          errors.push('messageDigest does not match TSTInfo');
        }
      }
      if (type === OID_CONTENT_TYPE) {
        sawType = true;
        if (oidString(values[0]) !== OID_TST_INFO) errors.push('contentType attribute is not TSTInfo');
      }
    }
    if (!sawDigest || !sawType) errors.push('Signed attributes lack messageDigest or contentType');
    // The signature covers the attributes encoded as a SET (tag 0x31), not the [0] form.
    const attrsDer = Buffer.from(whole(attrsNode));
    attrsDer[0] = 0x31;

    // Pick the signer certificate from the sid: issuerAndSerialNumber or subjectKeyIdentifier.
    let cert: X509Certificate | undefined;
    if (sid.tag === 0x30) {
      const serialHex = uintBytes(body(expectTag(kids(sid)[1], 0x02, 'sid serial'))).toString('hex').toUpperCase();
      cert = certs.find((c) => uintBytes(Buffer.from(c.serialNumber, 'hex')).toString('hex').toUpperCase() === serialHex);
    } else if (sid.tag === 0x80) {
      const ski = body(sid).toString('hex').toUpperCase();
      cert = certs.find((c) => /Subject Key Identifier/i.test(c.toString()) && c.toString().replace(/:/g, '').toUpperCase().includes(ski));
    }
    // A token without embedded certificates can still be checked against a pinned TSA certificate.
    if (!cert && opts?.trustedCerts?.length) {
      for (const pem of opts.trustedCerts) {
        const t = new X509Certificate(pem);
        if (crypto_verify(digestName, attrsDer, t, signature)) { cert = t; break; }
      }
    }
    if (!cert) return { valid: false, errors: [...errors, 'TSA certificate not found'] };

    if (!crypto_verify(digestName, attrsDer, cert, signature)) errors.push('TSA signature is invalid');
    if (!(cert.keyUsage ?? []).includes(OID_TIME_STAMPING)) errors.push('TSA certificate lacks the timeStamping key usage');
    if (genTime < new Date(cert.validFrom) || genTime > new Date(cert.validTo)) errors.push('genTime is outside the TSA certificate validity');

    let trusted = false;
    if (opts?.trustedCerts?.length) {
      for (const pem of opts.trustedCerts) {
        const t = new X509Certificate(pem);
        if (t.fingerprint256 === cert.fingerprint256 || (cert.checkIssued(t) && cert.verify(t.publicKey))) { trusted = true; break; }
      }
      if (!trusted) errors.push('TSA certificate is not trusted');
    }

    return { valid: errors.length === 0, genTime, serial, tsaCertFingerprint: cert.fingerprint256, trusted, errors };
  } catch (err) {
    return { valid: false, errors: [...errors, `Parsing error: ${(err as Error).message}`] };
  }
}

function crypto_verify(hash: string, dataToVerify: Buffer, cert: X509Certificate, signature: Buffer): boolean {
  try {
    return cryptoVerify(hash, dataToVerify, cert.publicKey, signature);
  } catch {
    return false;
  }
}
