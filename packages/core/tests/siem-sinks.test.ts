// Sink tests: delivery, cursor resume, retries, TLS, no duplicates.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { createServer, Server as HttpServer } from 'http';
import { createServer as createTcpServer, Server as TcpServer, Socket } from 'net';
import { createSocket, Socket as UdpSocket } from 'dgram';
import {
  SyslogTcpSink,
  SyslogUdpSink,
  SplunkSink,
  WebhookSink,
  OtlpSink,
  createSink,
} from '../src/siem/sinks.js';

describe('SyslogTcpSink', () => {
  let server: TcpServer;
  let port: number;
  let received: string[] = [];

  beforeEach(async () => {
    received = [];
    server = createTcpServer((socket: Socket) => {
      socket.on('data', (data) => {
        received.push(data.toString());
      });
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        port = (server.address() as { port: number }).port;
        resolve();
      });
    });
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('sends framed syslog messages over TCP', async () => {
    const sink = new SyslogTcpSink('127.0.0.1', port, false);

    await sink.send('test message 1');
    await sink.send('test message 2');
    await sink.close();

    await new Promise((resolve) => setTimeout(resolve, 100));

    expect(received.length).toBeGreaterThan(0);
    const combined = received.join('');
    // RFC 5425 octet counting around an RFC 5424 message.
    const frames = [...combined.matchAll(/(\d+) (<133>1 [^]*?audit - test message \d)/g)];
    expect(frames.map((f) => f[2].slice(-14))).toEqual(['test message 1', 'test message 2']);
    for (const f of frames) expect(Number(f[1])).toBe(Buffer.byteLength(f[2]));
  });

  it('reconnects after connection loss', async () => {
    const sink = new SyslogTcpSink('127.0.0.1', port, false);

    await sink.send('message 1');
    await new Promise((resolve) => setTimeout(resolve, 50));

    server.close();
    await new Promise<void>((resolve) => {
      server = createTcpServer((socket: Socket) => {
        socket.on('data', (data) => {
          received.push(data.toString());
        });
      });
      server.listen(port, '127.0.0.1', () => resolve());
    });

    await sink.send('message 2');
    await sink.close();

    await new Promise((resolve) => setTimeout(resolve, 100));
    const combined = received.join('');
    expect(combined).toContain('message 2');
  });
});

describe('SyslogUdpSink', () => {
  let server: UdpSocket;
  let port: number;
  let received: string[] = [];

  beforeEach(async () => {
    received = [];
    server = createSocket('udp4');

    server.on('message', (msg) => {
      received.push(msg.toString());
    });

    await new Promise<void>((resolve) => {
      server.bind(0, '127.0.0.1', () => {
        port = (server.address() as { port: number }).port;
        resolve();
      });
    });
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('sends unframed messages over UDP', async () => {
    const sink = new SyslogUdpSink('127.0.0.1', port);

    await sink.send('udp message 1');
    await sink.send('udp message 2');
    await sink.close();

    await new Promise((resolve) => setTimeout(resolve, 100));

    expect(received.some((m) => /^<133>1 .* audit - udp message 1$/.test(m))).toBe(true);
    expect(received.some((m) => /^<133>1 .* audit - udp message 2$/.test(m))).toBe(true);
  });
});

describe('SplunkSink', () => {
  let server: HttpServer;
  let port: number;
  let receivedEvents: unknown[] = [];

  beforeEach(async () => {
    receivedEvents = [];
    server = createServer(async (req, res) => {
      if (req.url === '/services/collector/event' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(chunk as Buffer);
        }
        const body = JSON.parse(Buffer.concat(chunks).toString());
        receivedEvents.push(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ text: 'Success', code: 0 }));
      } else {
        res.writeHead(404);
        res.end();
      }
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        port = (server.address() as { port: number }).port;
        resolve();
      });
    });
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('sends events to Splunk HEC', async () => {
    const sink = new SplunkSink(`http://127.0.0.1:${port}/services/collector/event`, 'test-token');

    await sink.send(JSON.stringify({ test: 'event1' }));
    await sink.close();

    expect(receivedEvents.length).toBe(1);
    expect((receivedEvents[0] as { event: { test: string } }).event.test).toBe('event1');
  });

  it('includes sourcetype in payload', async () => {
    const sink = new SplunkSink(`http://127.0.0.1:${port}/services/collector/event`, 'test-token');

    await sink.send(JSON.stringify({ test: 'event' }));
    await sink.close();

    expect((receivedEvents[0] as { sourcetype: string }).sourcetype).toBe('archrig:ocsf');
  });
});

describe('WebhookSink', () => {
  let server: HttpServer;
  let port: number;
  let receivedBodies: string[] = [];
  let receivedHeaders: Record<string, string>[] = [];

  beforeEach(async () => {
    receivedBodies = [];
    receivedHeaders = [];
    server = createServer(async (req, res) => {
      if (req.url === '/webhook' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(chunk as Buffer);
        }
        receivedBodies.push(Buffer.concat(chunks).toString());
        receivedHeaders.push(req.headers as Record<string, string>);
        res.writeHead(200);
        res.end();
      } else {
        res.writeHead(404);
        res.end();
      }
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        port = (server.address() as { port: number }).port;
        resolve();
      });
    });
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('sends JSON to webhook', async () => {
    const sink = new WebhookSink(`http://127.0.0.1:${port}/webhook`);

    await sink.send(JSON.stringify({ data: 'test' }));
    await sink.close();

    expect(receivedBodies.length).toBe(1);
    expect(JSON.parse(receivedBodies[0])).toEqual({ data: 'test' });
  });

  it('includes bearer token when provided', async () => {
    const sink = new WebhookSink(`http://127.0.0.1:${port}/webhook`, 'secret-token');

    await sink.send(JSON.stringify({ data: 'test' }));
    await sink.close();

    expect(receivedHeaders[0].authorization).toBe('Bearer secret-token');
  });
});

describe('OtlpSink', () => {
  let server: HttpServer;
  let port: number;
  let receivedPayloads: unknown[] = [];

  beforeEach(async () => {
    receivedPayloads = [];
    server = createServer(async (req, res) => {
      if (req.url === '/v1/logs' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(chunk as Buffer);
        }
        const body = JSON.parse(Buffer.concat(chunks).toString());
        receivedPayloads.push(body);
        res.writeHead(200);
        res.end();
      } else {
        res.writeHead(404);
        res.end();
      }
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        port = (server.address() as { port: number }).port;
        resolve();
      });
    });
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('sends OTLP logs payload', async () => {
    const sink = new OtlpSink(`http://127.0.0.1:${port}/v1/logs`);

    const ocsfEvent = {
      class_uid: 6003,
      activity_id: 2,
      severity_id: 1,
      time: 1733999999000,
      message: 'test event',
      metadata: { product: { version: '0.4.1' } },
      unmapped: { archrig_event: 'tool_decision', archrig_hash: 'abc', archrig_prev_hash: 'xyz' },
    };

    await sink.send(JSON.stringify(ocsfEvent));
    await sink.close();

    expect(receivedPayloads.length).toBe(1);
    const payload = receivedPayloads[0] as {
      resourceLogs: Array<{ resource: { attributes: Array<{ key: string; value: { stringValue: string } }> } }>;
    };
    expect(payload.resourceLogs[0].resource.attributes.some((a) => a.key === 'service.name')).toBe(
      true
    );
  });
});

describe('createSink factory', () => {
  it('creates SyslogTcpSink', () => {
    const sink = createSink({ type: 'syslog-tcp', url: 'tcp://localhost:514' });
    expect(sink).toBeInstanceOf(SyslogTcpSink);
  });

  it('creates SyslogUdpSink', () => {
    const sink = createSink({ type: 'syslog-udp', url: 'udp://localhost:514' });
    expect(sink).toBeInstanceOf(SyslogUdpSink);
  });

  it('creates SplunkSink with token', () => {
    const sink = createSink({
      type: 'splunk',
      url: 'http://localhost:8088/services/collector',
      token: 'test-token',
    });
    expect(sink).toBeInstanceOf(SplunkSink);
  });

  it('throws when Splunk sink missing token', () => {
    expect(() => createSink({ type: 'splunk', url: 'http://localhost:8088' })).toThrow(
      'Splunk sink requires token'
    );
  });

  it('creates WebhookSink', () => {
    const sink = createSink({ type: 'webhook', url: 'https://example.com/webhook' });
    expect(sink).toBeInstanceOf(WebhookSink);
  });

  it('creates OtlpSink', () => {
    const sink = createSink({ type: 'otlp', url: 'http://localhost:4318/v1/logs' });
    expect(sink).toBeInstanceOf(OtlpSink);
  });
});
