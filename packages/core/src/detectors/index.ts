// Detector registry. OWNER: lead. Cloud provider files are owned by worker P:
// lakera.ts, azure-prompt-shields.ts, bedrock-guardrails.ts, model-armor.ts, presidio.ts.
// Each exports: create(cfg: DetectorConfig, fetchImpl?: FetchLike): Detector
import type { Detector, DetectorConfig, DetectorVerdict, FetchLike } from './types.js';
import { createPatternDetector } from './patterns.js';
import { createLocalModelDetector } from './local-model.js';
import type { Finding } from '../runtime/contracts.js';

export * from './types.js';

const CLOUD: Record<string, string> = {
  'lakera': './lakera.js',
  'azure-prompt-shields': './azure-prompt-shields.js',
  'bedrock-guardrails': './bedrock-guardrails.js',
  'model-armor': './model-armor.js',
  'presidio': './presidio.js',
};

export async function createDetector(cfg: DetectorConfig, fetchImpl?: FetchLike): Promise<Detector> {
  if (cfg.type === 'patterns') return createPatternDetector();
  if (cfg.type === 'local-model') return createLocalModelDetector(cfg);
  const path = CLOUD[cfg.type];
  if (!path) throw new Error(`Unknown detector type: ${cfg.type}`);
  const mod = await import(path);
  return mod.create(cfg, fetchImpl) as Detector;
}

/** Run every configured provider on the text. Returns block findings for flagged verdicts. */
export async function runProviders(providers: DetectorConfig[] | undefined, text: string, fetchImpl?: FetchLike): Promise<{ findings: Finding[]; verdicts: Array<DetectorVerdict & { name: string }> }> {
  if (!providers?.length || !text) return { findings: [], verdicts: [] };
  const verdicts = await Promise.all(providers.map(async (p) => {
    try {
      const d = await createDetector(p, fetchImpl);
      return { name: p.type, ...(await d.detect(text)) };
    } catch (err) {
      const closed = (p.on_error ?? 'closed') === 'closed';
      return { name: p.type, flagged: closed, score: closed ? 1 : 0, categories: ['error'], error: err instanceof Error ? err.message : String(err), latencyMs: 0 };
    }
  }));
  const findings: Finding[] = verdicts.filter((v) => v.flagged).map((v) => ({
    kind: v.categories.some((c) => c.startsWith('pii')) ? 'pii' : 'injection',
    rule: v.error ? `detector_${v.name}_unavailable` : `detector_${v.name}`,
    action: 'block',
    control: 'AR-DEF-04',
  }));
  return { findings, verdicts };
}
