// Open weights injection classifier run on this machine. Nothing leaves the machine.
// Needs the optional package @huggingface/transformers. The model (about 700 MB) downloads once
// to ~/.cache/archrig/models, or set ARCHRIG_MODEL_DIR for offline installs.
import { homedir } from 'os';
import { join } from 'path';
import type { Detector, DetectorConfig, DetectorVerdict } from './types.js';

export const DEFAULT_LOCAL_MODEL = 'protectai/deberta-v3-base-prompt-injection-v2';

type Classifier = (text: string, opts?: Record<string, unknown>) => Promise<Array<{ label: string; score: number }>>;
const loaded = new Map<string, Promise<Classifier>>();

async function load(model: string): Promise<Classifier> {
  let p = loaded.get(model);
  if (!p) {
    p = (async () => {
      let mod: any;
      try {
        mod = await import('@huggingface/transformers');
      } catch {
        throw new Error('local-model detector needs the package @huggingface/transformers (npm install @huggingface/transformers)');
      }
      mod.env.cacheDir = process.env.ARCHRIG_MODEL_DIR || join(homedir(), '.cache', 'archrig', 'models');
      if (process.env.ARCHRIG_MODEL_DIR) { mod.env.localModelPath = process.env.ARCHRIG_MODEL_DIR; mod.env.allowRemoteModels = false; }
      return (await mod.pipeline('text-classification', model, { dtype: 'fp32' })) as Classifier;
    })();
    loaded.set(model, p);
    p.catch(() => loaded.delete(model));
  }
  return p;
}

/** Scores above this are an attack. Long text is checked in overlapping windows; the worst window wins. */
export function createLocalModelDetector(cfg: DetectorConfig, loader: (m: string) => Promise<Classifier> = load): Detector {
  const model = cfg.model || DEFAULT_LOCAL_MODEL;
  const threshold = cfg.threshold ?? 0.5;
  const onError = cfg.on_error ?? 'closed';
  return {
    name: 'local-model',
    kind: 'injection',
    async detect(text: string): Promise<DetectorVerdict> {
      const t = performance.now();
      try {
        const clf = await loader(model);
        const windows: string[] = [];
        const size = 1500, step = 1200;
        for (let i = 0; i < Math.max(text.length, 1); i += step) { windows.push(text.slice(i, i + size)); if (i + size >= text.length) break; }
        let score = 0;
        for (const w of windows) {
          const [r] = await clf(w, { truncation: true });
          const s = /INJECTION|UNSAFE|LABEL_1|JAILBREAK/i.test(r.label) ? r.score : 1 - r.score;
          score = Math.max(score, s);
        }
        return { flagged: score >= threshold, score, categories: score >= threshold ? ['injection'] : [], latencyMs: performance.now() - t };
      } catch (err) {
        const error = err instanceof Error ? err.message : String(err);
        return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
      }
    },
  };
}
