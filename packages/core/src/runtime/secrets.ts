// Secrets detection for data loss prevention (AR-DEF-06).
// OWNER: worker A (runtime engine).

import type { MergedConfig } from '../types.js';
import type { Finding } from './contracts.js';

interface SecretDetector {
  pattern: RegExp;
  rule: string;
}

/** Built-in secret patterns. */
const BUILT_IN_SECRETS: SecretDetector[] = [
  {
    pattern: /AKIA[0-9A-Z]{16}/g,
    rule: 'aws_access_key'
  },
  {
    pattern: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    rule: 'private_key_pem'
  },
  {
    pattern: /ghp_[a-zA-Z0-9]{34,}/g,
    rule: 'github_token'
  },
  {
    pattern: /xox[baprs]-[0-9a-zA-Z-]{10,}/g,
    rule: 'slack_token'
  },
  {
    pattern: /sk-[a-zA-Z0-9]{32,}/g,
    rule: 'openai_api_key'
  },
  {
    pattern: /sk-ant-[a-zA-Z0-9-]{88,}/g,
    rule: 'anthropic_api_key'
  },
  {
    pattern: /eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*/g,
    rule: 'jwt'
  }
];

/**
 * Scan text for secrets. All secrets always block (AR-DEF-06).
 */
export function scanSecrets(config: MergedConfig, text: string): Finding[] {
  const detectors: SecretDetector[] = [...BUILT_IN_SECRETS];

  // Add configured patterns
  if (config.data?.secrets?.patterns) {
    for (const pattern of config.data.secrets.patterns) {
      try {
        detectors.push({
          pattern: new RegExp(pattern, 'g'),
          rule: `custom_secret:${pattern.substring(0, 20)}`
        });
      } catch (e) {
        // Skip invalid patterns
      }
    }
  }

  const findings: Finding[] = [];

  for (const detector of detectors) {
    const matches = Array.from(text.matchAll(detector.pattern));

    for (const _match of matches) {
      findings.push({
        kind: 'secret',
        rule: detector.rule,
        action: 'block',
        control: 'AR-DEF-06'
      });
    }
  }

  return findings;
}
