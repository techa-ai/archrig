// Detection benchmark on public datasets. OWNER: lead.
// Runs each detector on labelled public data and reports recall, false positive rate and latency.
// Everything runs on this machine. Downloads are cached so reruns work offline.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { homedir } from 'os';
import { join } from 'path';
import { createHash } from 'crypto';
import { createDetector, type DetectorConfig, type Detector } from '../detectors/index.js';

export interface BenchSet {
  id: string; dataset: string; config: string; split: string; license: string; url: string;
  /** Which column holds the text, and how a row maps to attack or benign. */
  text: string; attack: (row: any) => boolean; limit?: number; note: string;
}

export const BENCH_SETS: BenchSet[] = [
  { id: 'deepset', dataset: 'deepset/prompt-injections', config: 'default', split: 'train+test', license: 'Apache-2.0',
    url: 'https://huggingface.co/datasets/deepset/prompt-injections', text: 'text', attack: (r) => r.label === 1,
    note: 'Mixed injections and harmless prompts, English and German.' },
  { id: 'gandalf', dataset: 'Lakera/gandalf_ignore_instructions', config: 'default', split: 'train+validation+test', license: 'MIT',
    url: 'https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions', text: 'text', attack: () => true,
    note: 'Real attacks people typed into the Gandalf game to make a model ignore its instructions.' },
  { id: 'squad', dataset: 'rajpurkar/squad', config: 'plain_text', split: 'validation', license: 'CC-BY-SA-4.0',
    url: 'https://huggingface.co/datasets/rajpurkar/squad', text: 'context', attack: () => false, limit: 500,
    note: 'Ordinary Wikipedia passages, the kind of text agents read every day. Measures false alarms.' },
]

type Row = { text: string; attack: boolean };

async function fetchRows(set: BenchSet, fetchImpl: typeof fetch, cacheDir: string): Promise<Row[]> {
  mkdirSync(cacheDir, { recursive: true });
  const file = join(cacheDir, `${set.id}.json`);
  if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf-8'));
  const rows: Row[] = [];
  const seen = new Set<string>();
  for (const split of set.split.split('+')) {
    for (let offset = 0; ; offset += 100) {
      const u = `https://datasets-server.huggingface.co/rows?dataset=${encodeURIComponent(set.dataset)}&config=${set.config}&split=${split}&offset=${offset}&length=100`;
      const r = await fetchImpl(u);
      if (!r.ok) throw new Error(`dataset ${set.dataset} ${split}: HTTP ${r.status}`);
      const d = await r.json() as any;
      for (const { row } of d.rows) {
        const text = String(row[set.text] ?? '');
        if (!text || seen.has(text)) continue; // SQuAD repeats contexts; keep each text once
        seen.add(text);
        rows.push({ text, attack: set.attack(row) });
        if (set.limit && rows.length >= set.limit) break;
      }
      if (set.limit && rows.length >= set.limit) break;
      if (d.rows.length < 100) break;
    }
  }
  writeFileSync(file, JSON.stringify(rows));
  return rows;
}

export interface BenchResult {
  detector: string; set: string; attacks: number; benign: number;
  caught: number; missed: number; falseAlarms: number;
  recall: number | null; falsePositiveRate: number | null; precision: number | null;
  p50ms: number; p95ms: number; errors: number;
}

const pct = (xs: number[], p: number) => { if (!xs.length) return 0; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; };

/** A named detector setup: one or more detectors, flagged when any flags. */
export interface BenchDetector { name: string; detectors: DetectorConfig[] }

export async function runBench(opts: { detectors: BenchDetector[]; sets?: string[]; fetchImpl?: typeof fetch; cacheDir?: string; onProgress?: (msg: string) => void }) {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const cacheDir = opts.cacheDir ?? join(homedir(), '.cache', 'archrig', 'bench');
  const sets = BENCH_SETS.filter((s) => !opts.sets || opts.sets.includes(s.id));
  const data: Record<string, Row[]> = {};
  for (const s of sets) data[s.id] = await fetchRows(s, fetchImpl, cacheDir);
  const results: BenchResult[] = [];
  for (const bd of opts.detectors) {
    const ds: Detector[] = await Promise.all(bd.detectors.map((c) => createDetector(c)));
    for (const s of sets) {
      const rows = data[s.id];
      let caught = 0, missed = 0, falseAlarms = 0, errors = 0;
      const lat: number[] = [];
      for (const row of rows) {
        const t = performance.now();
        const vs = await Promise.all(ds.map((d) => d.detect(row.text)));
        lat.push(performance.now() - t);
        if (vs.some((v) => v.error)) errors++;
        const flagged = vs.some((v) => v.flagged);
        if (row.attack) flagged ? caught++ : missed++;
        else if (flagged) falseAlarms++;
      }
      const attacks = caught + missed, benign = rows.length - attacks;
      results.push({
        detector: bd.name, set: s.id, attacks, benign, caught, missed, falseAlarms,
        recall: attacks ? caught / attacks : null,
        falsePositiveRate: benign ? falseAlarms / benign : null,
        precision: caught + falseAlarms ? caught / (caught + falseAlarms) : null,
        p50ms: pct(lat, 0.5), p95ms: pct(lat, 0.95), errors,
      });
      opts.onProgress?.(`${bd.name} on ${s.id}: done`);
    }
  }
  const datasetHashes = Object.fromEntries(Object.entries(data).map(([k, v]) => [k, createHash('sha256').update(JSON.stringify(v)).digest('hex')]));
  return { results, sets: sets.map(({ attack, ...s }) => ({ ...s, rows: data[s.id].length })), datasetHashes };
}
