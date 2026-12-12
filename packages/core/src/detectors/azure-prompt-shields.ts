// Azure AI Content Safety Prompt Shields
// Official documentation: https://learn.microsoft.com/en-us/azure/ai-services/content-safety/quickstart-jailbreak
// API verified from Microsoft Learn documentation 2026-12-11.
import type { Detector, DetectorConfig, DetectorVerdict, FetchLike } from './types.js';

export function create(cfg: DetectorConfig, fetchImpl: FetchLike = fetch): Detector {
  const keyEnv = cfg.api_key_env || 'AZURE_CONTENT_SAFETY_KEY';
  const timeoutMs = cfg.timeout_ms ?? 3000;
  const onError = cfg.on_error ?? 'closed';

  if (!cfg.endpoint) {
    throw new Error('azure-prompt-shields requires cfg.endpoint (your Azure Content Safety endpoint)');
  }

  const url = `${cfg.endpoint}/contentsafety/text:shieldPrompt?api-version=2024-09-01`;

  return {
    name: 'azure-prompt-shields',
    kind: 'both',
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
        const response = await fetchImpl(url, {
          method: 'POST',
          headers: {
            'Ocp-Apim-Subscription-Key': key,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            documents: [text],
          }),
          signal: controller.signal,
        });

        clearTimeout(timer);

        if (!response.ok) {
          const error = `HTTP ${response.status}`;
          return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
        }

        const data = await response.json() as {
          userPromptAnalysis?: { attackDetected: boolean };
          documentsAnalysis?: Array<{ attackDetected: boolean }>;
        };

        const userAttack = data.userPromptAnalysis?.attackDetected ?? false;
        const docAttack = data.documentsAnalysis?.some((d) => d.attackDetected) ?? false;
        const flagged = userAttack || docAttack;

        const categories: string[] = [];
        if (userAttack) categories.push('injection');
        if (docAttack) categories.push('injection:document');

        return { flagged, score: flagged ? 1 : 0, categories, latencyMs: performance.now() - t };
      } catch (err) {
        clearTimeout(timer);
        const error = err instanceof Error ? err.message.replace(/Ocp-Apim-Subscription-Key[^\s]+/g, 'Ocp-Apim-Subscription-Key [REDACTED]') : String(err);
        return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
      }
    },
  };
}
