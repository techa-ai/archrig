// AWS Bedrock ApplyGuardrail REST API with AWS SigV4 authentication
// Official documentation: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ApplyGuardrail.html
// API verified from AWS documentation 2026-12-11.
import { createHash, createHmac } from 'node:crypto';
import type { Detector, DetectorConfig, DetectorVerdict, FetchLike } from './types.js';

function sha256(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmac(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

function sign(key: string, msg: string): Buffer {
  return hmac(key, msg);
}

function getSignatureKey(key: string, dateStamp: string, region: string, service: string): Buffer {
  const kDate = hmac('AWS4' + key, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, 'aws4_request');
}

export function create(cfg: DetectorConfig, fetchImpl: FetchLike = fetch): Detector {
  const region = cfg.region || 'us-east-1';
  const timeoutMs = cfg.timeout_ms ?? 3000;
  const onError = cfg.on_error ?? 'closed';

  if (!cfg.guardrail_id || !cfg.guardrail_version) {
    throw new Error('bedrock-guardrails requires cfg.guardrail_id and cfg.guardrail_version');
  }

  const host = `bedrock-runtime.${region}.amazonaws.com`;
  const path = `/guardrail/${cfg.guardrail_id}/version/${cfg.guardrail_version}/apply`;
  const endpoint = `https://${host}${path}`;

  return {
    name: 'bedrock-guardrails',
    kind: 'both',
    async detect(text: string): Promise<DetectorVerdict> {
      const t = performance.now();
      const accessKey = process.env.AWS_ACCESS_KEY_ID;
      const secretKey = process.env.AWS_SECRET_ACCESS_KEY;
      const sessionToken = process.env.AWS_SESSION_TOKEN;

      if (!accessKey || !secretKey) {
        const error = 'Missing AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY';
        return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
      }

      const now = new Date();
      const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
      const dateStamp = amzDate.slice(0, 8);

      const body = JSON.stringify({
        source: 'INPUT',
        content: [{ text: { text } }],
      });

      const payloadHash = sha256(body);

      const headers: Record<string, string> = {
        'content-type': 'application/json',
        'host': host,
        'x-amz-date': amzDate,
      };

      if (sessionToken) {
        headers['x-amz-security-token'] = sessionToken;
      }

      const canonicalHeaders = Object.keys(headers)
        .sort()
        .map((k) => `${k}:${headers[k]}\n`)
        .join('');

      const signedHeaders = Object.keys(headers).sort().join(';');

      const canonicalRequest = [
        'POST',
        path,
        '',
        canonicalHeaders,
        signedHeaders,
        payloadHash,
      ].join('\n');

      const credentialScope = `${dateStamp}/${region}/bedrock/aws4_request`;
      const stringToSign = [
        'AWS4-HMAC-SHA256',
        amzDate,
        credentialScope,
        sha256(canonicalRequest),
      ].join('\n');

      const signingKey = getSignatureKey(secretKey, dateStamp, region, 'bedrock');
      const signature = hmac(signingKey, stringToSign).toString('hex');

      const authorization = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const fetchHeaders: Record<string, string> = {
          'Authorization': authorization,
          'Content-Type': 'application/json',
          'X-Amz-Date': amzDate,
        };

        if (sessionToken) {
          fetchHeaders['X-Amz-Security-Token'] = sessionToken;
        }

        const response = await fetchImpl(endpoint, {
          method: 'POST',
          headers: fetchHeaders,
          body,
          signal: controller.signal,
        });

        clearTimeout(timer);

        if (!response.ok) {
          const error = `HTTP ${response.status}`;
          return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
        }

        const data = await response.json() as {
          action: string;
          assessments?: Array<{
            topicPolicy?: { topics?: Array<{ name: string; type: string; detected: boolean }> };
            contentPolicy?: { filters?: Array<{ type: string; detected: boolean }> };
            sensitiveInformationPolicy?: { piiEntities?: Array<{ type: string; detected: boolean }> };
          }>;
        };

        const flagged = data.action === 'GUARDRAIL_INTERVENED';
        const categories: string[] = [];

        if (flagged && data.assessments) {
          for (const assessment of data.assessments) {
            if (assessment.topicPolicy?.topics) {
              for (const topic of assessment.topicPolicy.topics) {
                if (topic.detected) categories.push(`topic:${topic.name}`);
              }
            }
            if (assessment.contentPolicy?.filters) {
              for (const filter of assessment.contentPolicy.filters) {
                if (filter.detected) categories.push(`content:${filter.type}`);
              }
            }
            if (assessment.sensitiveInformationPolicy?.piiEntities) {
              for (const entity of assessment.sensitiveInformationPolicy.piiEntities) {
                if (entity.detected) categories.push(`pii:${entity.type}`);
              }
            }
          }
        }

        if (flagged && categories.length === 0) categories.push('violation');

        return { flagged, score: flagged ? 1 : 0, categories, latencyMs: performance.now() - t };
      } catch (err) {
        clearTimeout(timer);
        const error = err instanceof Error ? err.message : String(err);
        return { flagged: onError === 'closed', score: onError === 'closed' ? 1 : 0, categories: ['error'], error, latencyMs: performance.now() - t };
      }
    },
  };
}
