// SIEM transport safety: real TLS with a private CA, byte accurate framing, https only, header format.
import { describe, it, expect } from 'vitest';
import { execFileSync } from 'child_process';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { createServer } from 'tls';
import { SyslogTcpSink, octetFrame, syslog5424, requireHttps, createSink } from '../src/siem/sinks.js';

function hasOpenssl(): boolean {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return true; } catch { return false; }
}

describe('SIEM framing and URLs', () => {
  it('counts the frame length in bytes, not characters', () => {
    const msg = 'résumé ✓';
    const frame = octetFrame(msg);
    expect(frame.startsWith(`${Buffer.byteLength(msg)} `)).toBe(true);
    expect(Buffer.byteLength(msg)).toBeGreaterThan(msg.length);
  });

  it('writes an RFC 5424 header', () => {
    const line = syslog5424('{"a":1}', new Date('2026-12-12T00:00:00.000Z'));
    expect(line).toMatch(/^<133>1 2026-12-12T00:00:00\.000Z \S+ archrig \d+ audit - \{"a":1\}$/);
  });

  it('refuses plain http to a remote host', () => {
    expect(() => requireHttps('http://splunk.example.com:8088/services/collector')).toThrow(/https/);
    expect(() => createSink({ type: 'webhook', url: 'http://10.0.0.5/hook' })).toThrow(/https/);
    expect(requireHttps('https://splunk.example.com/x')).toBe('https://splunk.example.com/x');
    expect(requireHttps('http://127.0.0.1:9000/x')).toBe('http://127.0.0.1:9000/x');
  });
});

describe.skipIf(!hasOpenssl())('syslog over TLS', () => {
  const dir = mkdtempSync(join(tmpdir(), 'arsiem-'));
  const key = join(dir, 'key.pem');
  const cert = join(dir, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], { stdio: 'ignore' });

  function server(): Promise<{ port: number; got: Promise<string>; close: () => void }> {
    return new Promise((resolve) => {
      let done!: (s: string) => void;
      const got = new Promise<string>((r) => (done = r));
      const srv = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (sock) => {
        let buf = '';
        sock.on('data', (d) => { buf += d.toString(); if (buf.includes('}')) done(buf); });
      });
      srv.on('tlsClientError', () => {});
      srv.listen(0, '127.0.0.1', () => resolve({ port: (srv.address() as any).port, got, close: () => srv.close() }));
    });
  }

  it('rejects a certificate it does not trust', async () => {
    const s = await server();
    delete process.env.ARCHRIG_SIEM_CA_FILE;
    const sink = new SyslogTcpSink('localhost', s.port, true);
    await expect(sink.send('{"x":1}')).rejects.toThrow();
    s.close();
  });

  it('delivers over TLS when the private CA is configured', async () => {
    const s = await server();
    process.env.ARCHRIG_SIEM_CA_FILE = cert;
    try {
      const sink = new SyslogTcpSink('localhost', s.port, true);
      await sink.send('{"x":1}');
      const got = await s.got;
      expect(got).toMatch(/^\d+ <133>1 /);
      expect(got).toContain('{"x":1}');
      await sink.close();
    } finally {
      delete process.env.ARCHRIG_SIEM_CA_FILE;
      s.close();
    }
  });
});
