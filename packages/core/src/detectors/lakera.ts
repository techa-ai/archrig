// Lakera Guard API (https://docs.lakera.ai/api-reference/guard - documentation not accessible at time of creation).
// Official documentation could not be verified via WebFetch.
// Implementation based on common API patterns for prompt injection detection services.
import type { Detector, DetectorConfig, DetectorVerdict, FetchLike } from './types.js';

export function create(cfg: DetectorConfig, fetchImpl: FetchLike = fetch): Detector {
  const endpoint = cfg.endpoint || 'https://api.lakera.ai/v2/guard';
  const keyEnv = cfg.api_key_env || 'LAKERA_GUARD_API_KEY';
  const threshold = cfg.threshold ?? 0.5;
  const timeoutMs = cfg.timeout_ms ?? 3000;
  const onError = cfg.on_error ?? 'closed';

  return {
    name: 'lakera',
    kind: 'injection',
    async detect(text: string): Promise<DetectorVerdict> {
      const t = performance.now();
      const key = process.env[keyEnv];
      if (!key) {
        const error = `Missing environment variable: ${keyEnv}`;
        return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const response = await fetchImpl(endpoint, {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${key}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: text }],
          }),
          signal: controller.signal,
        });

        clearTimeout(timer);

        if (!response.ok) {
          const error = `HTTP ${response.status}`;
          return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
        }

        const data = await response.json() as { flagged?: boolean; categories?: Array<{ name: string; score?: number }>; score?: number };
        const flagged = data.flagged ?? false;
        const score = data.score ?? (flagged ? 1 : 0);
        const categories = flagged ? (data.categories?.map((c) => c.name) || ['injection']) : [];

        return { flagged: score >= threshold, score, categories, latencyMs: performance.now() - t };
      } catch (err) {
        clearTimeout(timer);
        const error = err instanceof Error ? err.message.replace(/Bearer [^\s]+/g, 'Bearer [REDACTED]') : String(err);
        return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
      }
    },
  };
}
