// PII detection and redaction (AR-GOV-04).
// OWNER: worker A (runtime engine).

import type { MergedConfig } from '../types.js';
import type { Finding } from './contracts.js';

interface PIIDetector {
  pattern: RegExp;
  rule: string;
  action: 'block' | 'redact' | 'approve';
}

/** Built-in PII patterns when no rules are configured. */
const BUILT_IN_PATTERNS: PIIDetector[] = [
  {
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
    rule: 'email',
    action: 'redact'
  },
  {
    // Payment card (13-19 digits, Luhn check)
    pattern: /\b(?:\d[ -]*?){13,19}\b/g,
    rule: 'payment_card',
    action: 'redact'
  },
  {
    // US SSN: 3-2-4 digits
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    rule: 'ssn',
    action: 'redact'
  },
  {
    // International phone: +1-999-999-9999 or similar
    pattern: /\+\d{1,3}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}/g,
    rule: 'phone',
    action: 'redact'
  },
  {
    // IBAN: 2 letters, 2 digits, up to 30 alphanumeric
    pattern: /\b[A-Z]{2}\d{2}[A-Z0-9]{1,30}\b/g,
    rule: 'iban',
    action: 'redact'
  }
];

/** Luhn algorithm to validate payment card numbers. */
function passesLuhn(digits: string): boolean {
  const stripped = digits.replace(/\D/g, '');
  if (stripped.length < 13 || stripped.length > 19) return false;

  let sum = 0;
  let isEven = false;

  for (let i = stripped.length - 1; i >= 0; i--) {
    let digit = parseInt(stripped[i], 10);

    if (isEven) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }

    sum += digit;
    isEven = !isEven;
  }

  return sum % 10 === 0;
}

/**
 * Scan text for PII and return findings.
 * Precedence: block > approve > redact.
 */
export function scanPII(config: MergedConfig, text: string): { findings: Finding[]; redacted: string } {
  const detectors: PIIDetector[] = [];

  // Add configured rules
  if (config.data?.pii?.rules) {
    for (const rule of config.data.pii.rules) {
      try {
        detectors.push({
          pattern: new RegExp(rule.pattern, 'g'),
          rule: rule.description || rule.pattern,
          action: rule.action
        });
      } catch (e) {
        // Skip invalid patterns
      }
    }
  }

  // Built-ins always apply, so a config that adds one rule does not switch off email, card or phone detection.
  // Set data.pii.builtins: false to turn them off. Fresh RegExp objects avoid shared lastIndex state.
  const builtinsOff = (config.data?.pii as { builtins?: boolean } | undefined)?.builtins === false;
  if (!builtinsOff) {
    for (const d of BUILT_IN_PATTERNS) {
      detectors.push({ ...d, pattern: new RegExp(d.pattern.source, d.pattern.flags) });
    }
  }

  const findings: Finding[] = [];
  let redacted = text;

  for (const detector of detectors) {
    const matches = Array.from(text.matchAll(detector.pattern));

    for (const match of matches) {
      // Special handling for payment cards: verify Luhn
      if (detector.rule === 'payment_card') {
        if (!passesLuhn(match[0])) {
          continue;
        }
      }

      findings.push({
        kind: 'pii',
        rule: detector.rule,
        action: detector.action,
        control: 'AR-GOV-04'
      });

      // Redact in the output text
      if (detector.action === 'redact') {
        redacted = redacted.replace(match[0], `[REDACTED:${detector.rule}]`);
      }
    }
  }

  return { findings, redacted };
}

/**
 * Get the most restrictive action from findings.
 * Precedence: block > approve > redact.
 */
export function getAction(findings: Finding[]): 'block' | 'redact' | 'approve' | 'allow' {
  let hasBlock = false;
  let hasApprove = false;
  let hasRedact = false;

  for (const finding of findings) {
    if (finding.action === 'block') hasBlock = true;
    if (finding.action === 'approve') hasApprove = true;
    if (finding.action === 'redact') hasRedact = true;
  }

  if (hasBlock) return 'block';
  if (hasApprove) return 'approve';
  if (hasRedact) return 'redact';
  return 'allow';
}
