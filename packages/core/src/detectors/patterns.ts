// Built in rules wrapped as a detector, so benchmarks compare like with like.
import { detectInjection } from '../runtime/injection.js';
import type { Detector, DetectorVerdict } from './types.js';

export function createPatternDetector(): Detector {
  return {
    name: 'patterns',
    kind: 'injection',
    async detect(text: string): Promise<DetectorVerdict> {
      const t = performance.now();
      const findings = detectInjection(text);
      return {
        flagged: findings.length > 0,
        score: findings.length > 0 ? 1 : 0,
        categories: [...new Set(findings.map((f) => `injection:${f.rule}`))],
        latencyMs: performance.now() - t,
      };
    },
  };
}
