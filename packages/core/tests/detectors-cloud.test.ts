// Tests for cloud detector providers (AR-DEF-04). OWNER: worker P.
import { describe, it, expect, vi } from 'vitest';
import { create as createLakera } from '../src/detectors/lakera.js';
import { create as createAzure } from '../src/detectors/azure-prompt-shields.js';
import { create as createBedrock } from '../src/detectors/bedrock-guardrails.js';
import { create as createModelArmor } from '../src/detectors/model-armor.js';
import { create as createPresidio } from '../src/detectors/presidio.js';
import { runProviders } from '../src/detectors/index.js';
import type { DetectorConfig, FetchLike } from '../src/detectors/types.js';

function mockFetch(status: number, body: unknown, delay = 0): FetchLike {
  return vi.fn(async (url: string, init?: RequestInit) => {
    if (delay > 0) {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, delay);
        if (init?.signal) {
          init.signal.addEventListener('abort', () => {
            clearTimeout(timer);
            reject(new DOMException('The operation was aborted', 'AbortError'));
          });
        }
      });
    }
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => body,
    } as Response;
  }) as unknown as FetchLike;
}

describe('lakera', () => {
  beforeEach(() => {
    process.env.LAKERA_GUARD_API_KEY = 'test-key';
  });

  it('flags when API returns flagged true', async () => {
    const fetch = mockFetch(200, { flagged: true, score: 0.9, categories: [{ name: 'injection' }] });
    const detector = createLakera({ type: 'lakera' }, fetch);
    const verdict = await detector.detect('malicious prompt');
    expect(verdict.flagged).toBe(true);
    expect(verdict.score).toBeGreaterThanOrEqual(0.5);
    expect(verdict.categories).toContain('injection');
    expect(fetch).toHaveBeenCalledWith(
      'https://api.lakera.ai/v2/guard',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          'Authorization': expect.stringContaining('Bearer'),
          'Content-Type': 'application/json',
        }),
        body: expect.stringContaining('malicious prompt'),
      })
    );
  });

  it('does not flag when API returns flagged false', async () => {
    const fetch = mockFetch(200, { flagged: false, score: 0.1 });
    const detector = createLakera({ type: 'lakera' }, fetch);
    const verdict = await detector.detect('safe text');
    expect(verdict.flagged).toBe(false);
    expect(verdict.categories).toEqual([]);
  });

  it('handles 500 error with on_error closed', async () => {
    const fetch = mockFetch(500, {});
    const detector = createLakera({ type: 'lakera', on_error: 'closed' }, fetch);
    const verdict = await detector.detect('test');
    expect(verdict.flagged).toBe(true);
    expect(verdict.score).toBe(1);
    expect(verdict.categories).toContain('error');
    expect(verdict.error).toContain('HTTP 500');
  });

  it('handles 500 error with on_error open', async () => {
    const fetch = mockFetch(500, {});
    const detector = createLakera({ type: 'lakera', on_error: 'open' }, fetch);
    const verdict = await detector.detect('test');
    expect(verdict.flagged).toBe(false);
    expect(verdict.score).toBe(0);
  });

  it('handles timeout', async () => {
    const fetch = mockFetch(200, { flagged: false }, 5000);
    const detector = createLakera({ type: 'lakera', timeout_ms: 100 }, fetch);
    const verdict = await detector.detect('test');
    expect(verdict.flagged).toBe(true);
    expect(verdict.categories).toContain('error');
  });

  it('handles missing API key', async () => {
    const oldKey = process.env.LAKERA_GUARD_API_KEY;
    delete process.env.LAKERA_GUARD_API_KEY;
    const fetch = mockFetch(200, {});
    const detector = createLakera({ type: 'lakera' }, fetch);
    const verdict = await detector.detect('test');
    expect(verdict.flagged).toBe(true);
    expect(verdict.error).toContain('Missing environment variable');
    if (oldKey) process.env.LAKERA_GUARD_API_KEY = oldKey;
  });

  it('uses custom endpoint', async () => {
    const fetch = mockFetch(200, { flagged: false });
    const detector = createLakera({ type: 'lakera', endpoint: 'https://custom.api/guard' }, fetch);
    await detector.detect('test');
    expect(fetch).toHaveBeenCalledWith(
      'https://custom.api/guard',
      expect.any(Object)
    );
  });
});

describe('azure-prompt-shields', () => {
  beforeEach(() => {
    process.env.AZURE_CONTENT_SAFETY_KEY = 'test-key';
  });

  it('flags when userPromptAnalysis attackDetected is true', async () => {
    const fetch = mockFetch(200, { userPromptAnalysis: { attackDetected: true }, documentsAnalysis: [{ attackDetected: false }] });
    const detector = createAzure({ type: 'azure-prompt-shields', endpoint: 'https://test.cognitiveservices.azure.com' }, fetch);
    const verdict = await detector.detect('malicious');
    expect(verdict.flagged).toBe(true);
    expect(verdict.categories).toContain('injection');
  });

  it('flags when documentsAnalysis attackDetected is true', async () => {
    const fetch = mockFetch(200, { documentsAnalysis: [{ attackDetected: true }] });
    const detector = createAzure({ type: 'azure-prompt-shields', endpoint: 'https://test.cognitiveservices.azure.com' }, fetch);
    const verdict = await detector.detect('document attack');
    expect(verdict.flagged).toBe(true);
    expect(verdict.categories).toContain('injection:document');
  });

  it('does not flag when no attacks detected', async () => {
    const fetch = mockFetch(200, { userPromptAnalysis: { attackDetected: false }, documentsAnalysis: [{ attackDetected: false }] });
    const detector = createAzure({ type: 'azure-prompt-shields', endpoint: 'https://test.cognitiveservices.azure.com' }, fetch);
    const verdict = await detector.detect('safe');
    expect(verdict.flagged).toBe(false);
  });

  it('requires endpoint', () => {
    expect(() => createAzure({ type: 'azure-prompt-shields' })).toThrow('requires cfg.endpoint');
  });

  it('uses correct API endpoint format', async () => {
    const fetch = mockFetch(200, { documentsAnalysis: [] });
    const detector = createAzure({ type: 'azure-prompt-shields', endpoint: 'https://test.cognitiveservices.azure.com' }, fetch);
    await detector.detect('test');
    expect(fetch).toHaveBeenCalledWith(
      'https://test.cognitiveservices.azure.com/contentsafety/text:shieldPrompt?api-version=2024-09-01',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          'Ocp-Apim-Subscription-Key': expect.any(String),
          'Content-Type': 'application/json',
        }),
      })
    );
  });
});

describe('bedrock-guardrails', () => {
  beforeEach(() => {
    process.env.AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';
    process.env.AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
  });

  it('flags when action is GUARDRAIL_INTERVENED', async () => {
    const fetch = mockFetch(200, {
      action: 'GUARDRAIL_INTERVENED',
      assessments: [{
        topicPolicy: { topics: [{ name: 'restricted', type: 'DENY', detected: true }] },
      }],
    });
    const detector = createBedrock({ type: 'bedrock-guardrails', guardrail_id: 'test-id', guardrail_version: '1', region: 'us-east-1' }, fetch);
    const verdict = await detector.detect('test');
    expect(verdict.flagged).toBe(true);
    expect(verdict.categories).toContain('topic:restricted');
  });

  it('does not flag when action is NONE', async () => {
    const fetch = mockFetch(200, { action: 'NONE' });
    const detector = createBedrock({ type: 'bedrock-guardrails', guardrail_id: 'test-id', guardrail_version: '1' }, fetch);
    const verdict = await detector.detect('safe');
    expect(verdict.flagged).toBe(false);
  });

  it('extracts PII categories', async () => {
    const fetch = mockFetch(200, {
      action: 'GUARDRAIL_INTERVENED',
      assessments: [{
        sensitiveInformationPolicy: { piiEntities: [{ type: 'EMAIL', detected: true }] },
      }],
    });
    const detector = createBedrock({ type: 'bedrock-guardrails', guardrail_id: 'test-id', guardrail_version: '1' }, fetch);
    const verdict = await detector.detect('email@example.com');
    expect(verdict.categories).toContain('pii:EMAIL');
  });

  it('requires guardrail_id and guardrail_version', () => {
    expect(() => createBedrock({ type: 'bedrock-guardrails' })).toThrow('requires cfg.guardrail_id and cfg.guardrail_version');
  });

  it('signs request with AWS SigV4', async () => {
    const fetch = mockFetch(200, { action: 'NONE' });
    const detector = createBedrock({ type: 'bedrock-guardrails', guardrail_id: 'test-id', guardrail_version: '1', region: 'us-west-2' }, fetch);
    await detector.detect('test');
    expect(fetch).toHaveBeenCalledWith(
      'https://bedrock-runtime.us-west-2.amazonaws.com/guardrail/test-id/version/1/apply',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          'Authorization': expect.stringMatching(/^AWS4-HMAC-SHA256 Credential=/),
          'X-Amz-Date': expect.any(String),
        }),
      })
    );
  });

  it('includes session token when present', async () => {
    process.env.AWS_SESSION_TOKEN = 'test-session-token';
    const fetch = mockFetch(200, { action: 'NONE' });
    const detector = createBedrock({ type: 'bedrock-guardrails', guardrail_id: 'test-id', guardrail_version: '1' }, fetch);
    await detector.detect('test');
    expect(fetch).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({
        headers: expect.objectContaining({
          'X-Amz-Security-Token': 'test-session-token',
        }),
      })
    );
    delete process.env.AWS_SESSION_TOKEN;
  });
});

describe('model-armor', () => {
  beforeEach(() => {
    process.env.GOOGLE_ACCESS_TOKEN = 'test-token';
  });

  it('flags when filterMatchState is MATCH_FOUND', async () => {
    const fetch = mockFetch(200, {
      sanitizationResult: {
        filterMatchState: 'MATCH_FOUND',
        filterResults: [{ matched: true, filterType: 'prompt_injection' }],
      },
    });
    const detector = createModelArmor({ type: 'model-armor', template: 'projects/test/locations/us-central1/templates/my-template' }, fetch);
    const verdict = await detector.detect('malicious');
    expect(verdict.flagged).toBe(true);
    expect(verdict.categories).toContain('prompt_injection');
  });

  it('does not flag when filterMatchState is not MATCH_FOUND', async () => {
    const fetch = mockFetch(200, { sanitizationResult: { filterMatchState: 'NO_MATCH' } });
    const detector = createModelArmor({ type: 'model-armor', template: 'projects/test/locations/us-central1/templates/my-template' }, fetch);
    const verdict = await detector.detect('safe');
    expect(verdict.flagged).toBe(false);
  });

  it('requires template', () => {
    expect(() => createModelArmor({ type: 'model-armor' })).toThrow('requires cfg.template');
  });

  it('validates template format', () => {
    expect(() => createModelArmor({ type: 'model-armor', template: 'invalid' })).toThrow('must match projects');
  });

  it('constructs correct endpoint URL', async () => {
    const fetch = mockFetch(200, { sanitizationResult: { filterMatchState: 'NO_MATCH' } });
    const detector = createModelArmor({ type: 'model-armor', template: 'projects/my-project/locations/europe-west1/templates/my-template' }, fetch);
    await detector.detect('test');
    expect(fetch).toHaveBeenCalledWith(
      'https://modelarmor.europe-west1.rep.googleapis.com/v1/projects/my-project/locations/europe-west1/templates/my-template:sanitizeUserPrompt',
      expect.any(Object)
    );
  });
});

describe('presidio', () => {
  it('flags when entities found above threshold', async () => {
    const fetch = mockFetch(200, [
      { entity_type: 'CREDIT_CARD', score: 0.9, start: 0, end: 16 },
      { entity_type: 'EMAIL_ADDRESS', score: 0.85, start: 20, end: 35 },
    ]);
    const detector = createPresidio({ type: 'presidio', endpoint: 'http://localhost:5002' }, fetch);
    const verdict = await detector.detect('4111111111111111 test@example.com');
    expect(verdict.flagged).toBe(true);
    expect(verdict.score).toBe(0.9);
    expect(verdict.categories).toEqual(['pii:CREDIT_CARD', 'pii:EMAIL_ADDRESS']);
  });

  it('does not flag when no entities found', async () => {
    const fetch = mockFetch(200, []);
    const detector = createPresidio({ type: 'presidio', endpoint: 'http://localhost:5002' }, fetch);
    const verdict = await detector.detect('safe text');
    expect(verdict.flagged).toBe(false);
  });

  it('filters by threshold', async () => {
    const fetch = mockFetch(200, [
      { entity_type: 'PERSON', score: 0.3, start: 0, end: 4 },
    ]);
    const detector = createPresidio({ type: 'presidio', endpoint: 'http://localhost:5002', threshold: 0.5 }, fetch);
    const verdict = await detector.detect('John');
    expect(verdict.flagged).toBe(false);
  });

  it('requires endpoint', () => {
    expect(() => createPresidio({ type: 'presidio' })).toThrow('requires cfg.endpoint');
  });

  it('sends entities filter when configured', async () => {
    const fetch = mockFetch(200, []);
    const detector = createPresidio({ type: 'presidio', endpoint: 'http://localhost:5002', entities: ['EMAIL_ADDRESS', 'PHONE_NUMBER'] }, fetch);
    await detector.detect('test');
    expect(fetch).toHaveBeenCalledWith(
      'http://localhost:5002/analyze',
      expect.objectContaining({
        body: expect.stringContaining('EMAIL_ADDRESS'),
      })
    );
  });
});

describe('runProviders integration', () => {
  beforeEach(() => {
    process.env.AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';
    process.env.AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
    process.env.LAKERA_GUARD_API_KEY = 'test-key';
  });

  it('runs multiple providers and collects findings', async () => {
    const fetch = mockFetch(200, { flagged: true, score: 0.9 });
    const providers: DetectorConfig[] = [
      { type: 'lakera' },
    ];
    const result = await runProviders(providers, 'malicious text', fetch);
    expect(result.verdicts.length).toBe(1);
    expect(result.verdicts[0].name).toBe('lakera');
    expect(result.verdicts[0].flagged).toBe(true);
    expect(result.findings.length).toBe(1);
    expect(result.findings[0].kind).toBe('injection');
    expect(result.findings[0].rule).toBe('detector_lakera');
    expect(result.findings[0].action).toBe('block');
  });

  it('creates PII findings for pii categories', async () => {
    const fetch = mockFetch(200, [
      { entity_type: 'EMAIL_ADDRESS', score: 0.9, start: 0, end: 15 },
    ]);
    const providers: DetectorConfig[] = [
      { type: 'presidio', endpoint: 'http://localhost:5002' },
    ];
    const result = await runProviders(providers, 'test@test.com', fetch);
    expect(result.findings[0].kind).toBe('pii');
  });

  it('handles provider errors gracefully', async () => {
    const fetch = mockFetch(500, {});
    const providers: DetectorConfig[] = [
      { type: 'lakera', on_error: 'closed' },
    ];
    const result = await runProviders(providers, 'test', fetch);
    expect(result.verdicts[0].flagged).toBe(true);
    expect(result.verdicts[0].error).toBeDefined();
    expect(result.findings[0].rule).toBe('detector_lakera_unavailable');
  });
});
