// Microsoft Presidio analyzer (self-hosted)
// Official documentation: https://microsoft.github.io/presidio/analyzer/ (documentation not accessible at time of creation).
// Implementation based on common Presidio API patterns from community usage.
import type { Detector, DetectorConfig, DetectorVerdict, FetchLike } from './types.js';

export function create(cfg: DetectorConfig, fetchImpl: FetchLike = fetch): Detector {
  const timeoutMs = cfg.timeout_ms ?? 3000;
  const threshold = cfg.threshold ?? 0.5;
  const onError = cfg.on_error ?? 'closed';

  if (!cfg.endpoint) {
    throw new Error('presidio requires cfg.endpoint (your self-hosted Presidio analyzer URL)');
  }

  const url = `${cfg.endpoint}/analyze`;

  return {
    name: 'presidio',
    kind: 'pii',
    async detect(text: string): Promise<DetectorVerdict> {
      const t = performance.now();

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const body: { text: string; language: string; entities?: string[] } = {
          text,
          language: 'en',
        };

        if (cfg.entities) {
          body.entities = cfg.entities;
        }

        const response = await fetchImpl(url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(body),
          signal: controller.signal,
        });

        clearTimeout(timer);

        if (!response.ok) {
          const error = `HTTP ${response.status}`;
          return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
        }

        const data = await response.json() as Array<{
          entity_type: string;
          score: number;
          start: number;
          end: number;
        }>;

        const matched = data.filter((r) => r.score >= threshold);
        const flagged = matched.length > 0;
        const score = matched.length > 0 ? Math.max(...matched.map((r) => r.score)) : 0;
        const categories = flagged ? Array.from(new Set(matched.map((r) => `pii:${r.entity_type}`))).sort() : [];

        return { flagged, score, categories, latencyMs: performance.now() - t };
      } catch (err) {
        clearTimeout(timer);
        const error = err instanceof Error ? err.message : String(err);
        return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
      }
    },
  };
}
