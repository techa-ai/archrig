// archrig bench: detection benchmark on public datasets. OWNER: lead.
import { writeFileSync } from 'fs';
import { cpus, platform, arch, release } from 'os';
import { runBench, type BenchDetector } from '../../bench/index.js';

const PRESETS: Record<string, BenchDetector> = {
  patterns: { name: 'ArchRig rules', detectors: [{ type: 'patterns' }] },
  'local-model': { name: 'Local model', detectors: [{ type: 'local-model' }] },
  combined: { name: 'Rules + local model', detectors: [{ type: 'patterns' }, { type: 'local-model' }] },
};

function flag(args: string[], n: string) { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; }

export async function run(args: string[]): Promise<void> {
  const names = (flag(args, '--detectors') || 'patterns,local-model,combined').split(',');
  const sets = flag(args, '--sets')?.split(',');
  const detectors = names.map((n) => { const p = PRESETS[n]; if (!p) { console.error(`Unknown detector preset ${n}. Use: ${Object.keys(PRESETS).join(', ')}`); process.exit(1); } return p; });
  const started = new Date().toISOString();
  const out = await runBench({ detectors, sets, onProgress: (m) => console.error(m) });
  const report = {
    tool: 'archrig bench', version: process.env.npm_package_version || '0.3', started, finished: new Date().toISOString(),
    machine: { platform: platform(), arch: arch(), os: release(), cpu: cpus()[0]?.model, cores: cpus().length, node: process.version },
    ...out,
  };
  if (args.includes('--json')) console.log(JSON.stringify(report, null, 2));
  else {
    console.log('Detector                  | Set      | Attacks | Caught | Recall | Benign | False alarms | FPR    | p50 ms');
    for (const r of out.results) {
      const f = (x: number | null) => (x === null ? '-' : (x * 100).toFixed(1) + '%');
      console.log(`${r.detector.padEnd(25)} | ${r.set.padEnd(8)} | ${String(r.attacks).padStart(7)} | ${String(r.caught).padStart(6)} | ${f(r.recall).padStart(6)} | ${String(r.benign).padStart(6)} | ${String(r.falseAlarms).padStart(12)} | ${f(r.falsePositiveRate).padStart(6)} | ${r.p50ms.toFixed(1)}`);
    }
  }
  const o = flag(args, '--out');
  if (o) writeFileSync(o, JSON.stringify(report, null, 2));
}
