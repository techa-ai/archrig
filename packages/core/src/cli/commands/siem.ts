// SIEM integration: export ledger to OCSF/CEF/JSONL or forward to syslog/Splunk/webhook/OTLP.

import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { join } from 'path';
import { AuditLedger } from '../../ledger/index.js';
import { ledgerPath, stateDir } from '../../runtime/contracts.js';
import { toOcsf } from '../../siem/ocsf.js';
import { toCef, toJsonl } from '../../siem/formats.js';
import { createSink, Sink, SinkConfig } from '../../siem/sinks.js';
import { readFileSync as readPackageJson } from 'fs';

const pkg = JSON.parse(
  readFileSync(new URL('../../../package.json', import.meta.url), 'utf-8')
);

export async function run(args: string[]): Promise<void> {
  const [subcommand] = args;

  if (subcommand === 'export') {
    await runExport(args.slice(1));
  } else if (subcommand === 'forward') {
    await runForward(args.slice(1));
  } else {
    console.log(
      'Usage:\n' +
        '  archrig siem export --format ocsf|cef|jsonl [--since <iso>] [--out <file>]\n' +
        '  archrig siem forward --sink syslog-tcp|syslog-udp|splunk|webhook|otlp --url <url> [--follow]'
    );
    process.exit(1);
  }
}

async function runExport(args: string[]): Promise<void> {
  const format = getArg(args, '--format', 'ocsf');
  const since = getArg(args, '--since', '');
  const out = getArg(args, '--out', '');

  const root = process.cwd();
  const ledger = new AuditLedger(ledgerPath(root));
  const entries = ledger.entries();

  let filtered = entries;
  if (since) {
    const sinceTime = new Date(since).getTime();
    filtered = entries.filter((e) => new Date(e.timestamp).getTime() >= sinceTime);
  }

  const lines: string[] = [];
  for (const entry of filtered) {
    const ocsfEvent = toOcsf(entry, pkg.version);
    if (format === 'ocsf' || format === 'jsonl') {
      lines.push(toJsonl(ocsfEvent));
    } else if (format === 'cef') {
      lines.push(toCef(ocsfEvent));
    } else {
      throw new Error(`Unknown format: ${format}`);
    }
  }

  const output = lines.join('\n') + (lines.length > 0 ? '\n' : '');
  if (out) {
    writeFileSync(out, output);
    console.log(`Exported ${filtered.length} events to ${out}`);
  } else {
    process.stdout.write(output);
  }
}

async function runForward(args: string[]): Promise<void> {
  const sinkType = getArg(args, '--sink', '') as SinkConfig['type'];
  const url = getArg(args, '--url', '');
  const follow = args.includes('--follow');

  if (!sinkType || !url) {
    throw new Error('--sink and --url are required');
  }

  const useTls = args.includes('--tls');
  // Each sink reads only its own token, so a token is never sent to a different system.
  const tokenVar: Record<string, string> = { splunk: 'ARCHRIG_SPLUNK_TOKEN', webhook: 'ARCHRIG_WEBHOOK_TOKEN', otlp: 'ARCHRIG_OTLP_TOKEN' };
  const token = tokenVar[sinkType] ? process.env[tokenVar[sinkType]] : undefined;

  const sinkConfig: SinkConfig = { type: sinkType, url, tls: useTls, token };
  const sink = createSink(sinkConfig);

  const root = process.cwd();
  const ledger = new AuditLedger(ledgerPath(root));
  const cursorPath = join(stateDir(root), 'siem-cursor.txt');

  mkdirSync(stateDir(root), { recursive: true });

  let lastHash = '';
  if (existsSync(cursorPath)) {
    lastHash = readFileSync(cursorPath, 'utf-8').trim();
  }

  const forwarder = new Forwarder(ledger, sink, cursorPath, lastHash, pkg.version);

  if (follow) {
    await forwarder.tail();
  } else {
    await forwarder.catchUp();
    await sink.close();
  }
}

class Forwarder {
  constructor(
    private ledger: AuditLedger,
    private sink: Sink,
    private cursorPath: string,
    private lastHash: string,
    private version: string
  ) {}

  async catchUp(): Promise<void> {
    const entries = this.ledger.entries();
    let startIndex = 0;
    if (this.lastHash) {
      const found = entries.findIndex((e) => e.hash === this.lastHash);
      // Refuse rather than resend everything or skip events silently.
      if (found === -1) throw new Error(`SIEM cursor ${this.lastHash.slice(0, 12)} is not in this ledger. Delete ${this.cursorPath} to send the whole ledger again.`);
      startIndex = found + 1;
    }

    for (let i = startIndex; i < entries.length; i++) {
      const entry = entries[i];
      await this.forward(entry);
    }
  }

  async tail(): Promise<void> {
    await this.catchUp();

    console.log('Following ledger for new events (Ctrl+C to stop)...');
    // One pass at a time; a failed pass is reported and retried on the next round, never lost.
    for (;;) {
      await new Promise((r) => setTimeout(r, 2000));
      try {
        await this.catchUp();
      } catch (err) {
        console.error(`SIEM forward paused: ${(err as Error).message}`);
      }
    }
  }

  private async forward(entry: { timestamp: string; event: string; data: Record<string, unknown>; hash: string; previousHash: string }): Promise<void> {
    const ocsfEvent = toOcsf(entry, this.version);
    const message = toJsonl(ocsfEvent);

    let attempts = 0;
    const maxAttempts = 5;
    let delay = 1000;

    while (attempts < maxAttempts) {
      try {
        await this.sink.send(message);
        this.lastHash = entry.hash;
        writeFileSync(this.cursorPath, this.lastHash);
        return;
      } catch (error) {
        attempts++;
        if (attempts >= maxAttempts) {
          console.error(`Failed to forward event after ${maxAttempts} attempts: ${(error as Error).message}`);
          throw error;
        }
        console.warn(`Forward attempt ${attempts} failed, retrying in ${delay}ms...`);
        await new Promise((resolve) => setTimeout(resolve, delay));
        delay *= 2;
      }
    }
  }
}

function getArg(args: string[], flag: string, defaultValue: string): string {
  const index = args.indexOf(flag);
  if (index === -1 || index === args.length - 1) return defaultValue;
  return args[index + 1];
}
