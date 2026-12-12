// SIEM sinks: syslog (TCP/TLS, UDP), Splunk HEC, webhook, OTLP.

import { createConnection, Socket } from 'net';
import { connect as tlsConnect, TLSSocket } from 'tls';
import { createSocket, Socket as UdpSocket } from 'dgram';
import { readFileSync } from 'fs';
import { hostname } from 'os';

/** Wrap a message in an RFC 5424 header: facility local0 (16), severity notice (5). */
export function syslog5424(message: string, now: Date = new Date()): string {
  const host = (hostname() || '-').replace(/[^\x21-\x7e]/g, '').slice(0, 255) || '-';
  return `<${16 * 8 + 5}>1 ${now.toISOString()} ${host} archrig ${process.pid} audit - ${message}`;
}

/** RFC 5425 octet counting frame: the length is in bytes, not characters. */
export function octetFrame(message: string): string {
  return `${Buffer.byteLength(message, 'utf8')} ${message}`;
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

/** HTTP sinks must use https, except to this machine (for a local collector or tests). */
export function requireHttps(raw: string): string {
  const u = new URL(raw);
  if (u.protocol === 'https:') return raw;
  if (u.protocol === 'http:' && LOCAL_HOSTS.has(u.hostname)) return raw;
  throw new Error(`SIEM URL must use https (plain http is only allowed to localhost): ${u.protocol}//${u.host}`);
}

const HTTP_OPTS = { redirect: 'error' as const };
const timeout = () => AbortSignal.timeout(15_000);

export interface SinkConfig {
  type: 'syslog-tcp' | 'syslog-udp' | 'splunk' | 'webhook' | 'otlp';
  url: string;
  tls?: boolean;
  token?: string;
}

export interface Sink {
  send(message: string): Promise<void>;
  close(): Promise<void>;
}

/** Syslog over TCP with optional TLS (RFC 5425). */
export class SyslogTcpSink implements Sink {
  private socket?: Socket | TLSSocket;
  private connecting?: Promise<void>;

  constructor(
    private host: string,
    private port: number,
    private useTls: boolean
  ) {}

  async send(message: string): Promise<void> {
    await this.ensureConnected();
    const frame = octetFrame(syslog5424(message));
    return new Promise((resolve, reject) => {
      this.socket!.write(frame, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  async close(): Promise<void> {
    if (this.socket) {
      this.socket.end();
      this.socket = undefined;
    }
  }

  private async ensureConnected(): Promise<void> {
    if (this.socket && !this.socket.destroyed) return;
    if (this.connecting) return this.connecting;

    this.connecting = new Promise((resolve, reject) => {
      if (this.useTls) {
        // Certificates are always checked. A private CA can be given in ARCHRIG_SIEM_CA_FILE.
        const caFile = process.env.ARCHRIG_SIEM_CA_FILE;
        this.socket = tlsConnect(
          { host: this.host, port: this.port, servername: this.host, rejectUnauthorized: true, minVersion: 'TLSv1.2', ...(caFile ? { ca: readFileSync(caFile) } : {}) },
          () => resolve(),
        );
      } else {
        this.socket = createConnection({ host: this.host, port: this.port }, () => resolve());
      }
      this.socket.on('error', (err) => {
        // Drop the broken socket so the next send reconnects.
        this.socket?.destroy();
        this.socket = undefined;
        reject(err);
      });
    });

    try {
      await this.connecting;
    } finally {
      this.connecting = undefined;
    }
  }
}

/** Syslog over UDP (RFC 5424). */
export class SyslogUdpSink implements Sink {
  private socket: UdpSocket;

  constructor(
    private host: string,
    private port: number
  ) {
    this.socket = createSocket('udp4');
  }

  async send(message: string): Promise<void> {
    return new Promise((resolve, reject) => {
      this.socket.send(syslog5424(message), this.port, this.host, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  async close(): Promise<void> {
    return new Promise((resolve) => {
      this.socket.close(() => resolve());
    });
  }
}

/** Splunk HTTP Event Collector. */
export class SplunkSink implements Sink {
  constructor(
    private url: string,
    private token: string
  ) {}

  async send(message: string): Promise<void> {
    const event = JSON.parse(message);
    const payload = { event, sourcetype: 'archrig:ocsf' };

    const response = await fetch(this.url, {
      method: 'POST',
      headers: {
        Authorization: `Splunk ${this.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
      ...HTTP_OPTS,
      signal: timeout(),
    });

    if (!response.ok) {
      throw new Error(`Splunk HEC returned ${response.status}: ${await response.text()}`);
    }
  }

  async close(): Promise<void> {
    // HTTP client needs no teardown
  }
}

/** Generic HTTPS webhook. */
export class WebhookSink implements Sink {
  constructor(
    private url: string,
    private token?: string
  ) {}

  async send(message: string): Promise<void> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`;
    }

    const response = await fetch(this.url, {
      method: 'POST',
      headers,
      body: message,
      ...HTTP_OPTS,
      signal: timeout(),
    });

    if (!response.ok) {
      throw new Error(`Webhook returned ${response.status}: ${await response.text()}`);
    }
  }

  async close(): Promise<void> {
    // HTTP client needs no teardown
  }
}

/** OpenTelemetry logs over OTLP/HTTP JSON. */
export class OtlpSink implements Sink {
  constructor(
    private url: string,
    private token?: string
  ) {}

  async send(message: string): Promise<void> {
    const event = JSON.parse(message);
    const otlpPayload = {
      resourceLogs: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: 'archrig' } },
              { key: 'service.version', value: { stringValue: event.metadata.product.version } },
            ],
          },
          scopeLogs: [
            {
              scope: { name: 'archrig.ledger' },
              logRecords: [
                {
                  timeUnixNano: String(event.time * 1_000_000),
                  severityNumber: mapSeverityToOtlp(event.severity_id),
                  body: { stringValue: event.message },
                  attributes: [
                    { key: 'event.name', value: { stringValue: event.unmapped.archrig_event } },
                    { key: 'ocsf.class_uid', value: { intValue: event.class_uid } },
                    { key: 'ocsf.activity_id', value: { intValue: event.activity_id } },
                    { key: 'archrig.hash', value: { stringValue: event.unmapped.archrig_hash } },
                    {
                      key: 'archrig.prev_hash',
                      value: { stringValue: event.unmapped.archrig_prev_hash },
                    },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`;
    }

    const response = await fetch(this.url, {
      method: 'POST',
      headers,
      body: JSON.stringify(otlpPayload),
      ...HTTP_OPTS,
      signal: timeout(),
    });

    if (!response.ok) {
      throw new Error(`OTLP endpoint returned ${response.status}: ${await response.text()}`);
    }
  }

  async close(): Promise<void> {
    // HTTP client needs no teardown
  }
}

function mapSeverityToOtlp(severityId: number): number {
  // OTLP severity numbers: 1-4 TRACE, 5-8 DEBUG, 9-12 INFO, 13-16 WARN, 17-20 ERROR, 21-24 FATAL
  switch (severityId) {
    case 1:
      return 9; // Info
    case 2:
      return 11; // Info2
    case 3:
      return 13; // Warn
    case 4:
      return 17; // Error
    case 5:
    case 6:
      return 21; // Fatal
    default:
      return 0;
  }
}

export function createSink(config: SinkConfig): Sink {
  switch (config.type) {
    case 'syslog-tcp': {
      const url = new URL(config.url);
      return new SyslogTcpSink(url.hostname, Number(url.port) || 514, config.tls || false);
    }
    case 'syslog-udp': {
      const url = new URL(config.url);
      return new SyslogUdpSink(url.hostname, Number(url.port) || 514);
    }
    case 'splunk':
      if (!config.token) throw new Error('Splunk sink requires token');
      return new SplunkSink(requireHttps(config.url), config.token);
    case 'webhook':
      return new WebhookSink(requireHttps(config.url), config.token);
    case 'otlp':
      return new OtlpSink(requireHttps(config.url), config.token);
    default:
      throw new Error(`Unknown sink type: ${(config as SinkConfig).type}`);
  }
}
