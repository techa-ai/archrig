// Google Cloud Model Armor sanitizeUserPrompt
// Official documentation: https://cloud.google.com/model-armor/docs/sanitize-prompt (documentation not accessible at time of creation).
// Implementation based on common Google Cloud API patterns.
import type { Detector, DetectorConfig, DetectorVerdict, FetchLike } from './types.js';

export function create(cfg: DetectorConfig, fetchImpl: FetchLike = fetch): Detector {
  const keyEnv = cfg.api_key_env || 'GOOGLE_ACCESS_TOKEN';
  const timeoutMs = cfg.timeout_ms ?? 3000;
  const onError = cfg.on_error ?? 'closed';

  if (!cfg.template) {
    throw new Error('model-armor requires cfg.template (projects/<p>/locations/<l>/templates/<t>)');
  }

  const match = cfg.template.match(/projects\/[^/]+\/locations\/([^/]+)\/templates\/[^/]+/);
  if (!match) {
    throw new Error('model-armor cfg.template must match projects/<p>/locations/<l>/templates/<t>');
  }

  const location = match[1];
  const url = `https://modelarmor.${location}.rep.googleapis.com/v1/${cfg.template}:sanitizeUserPrompt`;

  return {
    name: 'model-armor',
    kind: 'injection',
    async detect(text: string): Promise<DetectorVerdict> {
      const t = performance.now();
      const token = process.env[keyEnv];
      if (!token) {
        const error = `Missing environment variable: ${keyEnv}`;
        return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const response = await fetchImpl(url, {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            userPromptData: { text },
          }),
          signal: controller.signal,
        });

        clearTimeout(timer);

        if (!response.ok) {
          const error = `HTTP ${response.status}`;
          return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
        }

        const data = await response.json() as {
          sanitizationResult?: {
            filterMatchState?: string;
            filterResults?: Array<{ matched: boolean; filterType: string }>;
          };
        };

        const flagged = data.sanitizationResult?.filterMatchState === 'MATCH_FOUND';
        const categories: string[] = [];

        if (flagged && data.sanitizationResult?.filterResults) {
          for (const result of data.sanitizationResult.filterResults) {
            if (result.matched) categories.push(result.filterType);
          }
        }

        if (flagged && categories.length === 0) categories.push('injection');

        return { flagged, score: flagged ? 1 : 0, categories, latencyMs: performance.now() - t };
      } catch (err) {
        clearTimeout(timer);
        const error = err instanceof Error ? err.message.replace(/Bearer [^\s]+/g, 'Bearer [REDACTED]') : String(err);
        return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
      }
    },
  };
}
