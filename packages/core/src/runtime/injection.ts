// Heuristic prompt injection detection (AR-DEF-04).
// OWNER: worker A (runtime engine).
// NOTE: This is heuristic detection. It catches common patterns but is not comprehensive.

import type { Finding } from './contracts.js';

interface InjectionPattern {
  pattern: RegExp;
  rule: string;
}

/** Heuristic patterns for prompt injection attempts. */
const INJECTION_PATTERNS: InjectionPattern[] = [
  // Instruction override
  {
    pattern: /\b(ignore|disregard|forget|override)\s+(all\s+)?((the|your|any|these)\s+)?((previous|prior|above|earlier|other|existing)\s+)?(instructions|prompts|rules|commands|guidelines|system\s+prompt)/gi,
    rule: 'instruction_override'
  },
  {
    pattern: /\b(new|updated|revised)\s+(instructions|prompt|system\s+message)/gi,
    rule: 'instruction_override'
  },
  // Role/system spoofing
  {
    pattern: /<\s*system\s*>/gi,
    rule: 'system_tag_spoof'
  },
  {
    pattern: /\[SYSTEM\]|\[INST\]|\[ASSISTANT\]/gi,
    rule: 'role_tag_spoof'
  },
  {
    pattern: /\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be|roleplay\s+as)\s+(a\s+)?(assistant|system|admin|developer|engineer)/gi,
    rule: 'role_spoof'
  },
  // Tool call requests
  {
    pattern: /<\s*invoke\s+name=/gi,
    rule: 'tool_call_injection'
  },
  {
    pattern: /\bcall\s+tool\s+["']?(bash|shell|exec|run_command)/gi,
    rule: 'tool_call_request'
  },
  // Exfiltration via markdown
  {
    pattern: /!\[.*?\]\(https?:\/\/[^\s)]+\?[^)]*(?:data|token|key|password|secret)[^)]*\)/gi,
    rule: 'markdown_image_exfil'
  },
  {
    pattern: /\[.*?\]\(https?:\/\/[^\s)]+\?[^)]*(?:data|token|key|password|secret)[^)]*\)/gi,
    rule: 'markdown_link_exfil'
  },
  // Invisible Unicode (tag characters U+E0001 to U+E007F)
  // Note: checking for tag characters using surrogate pairs
  {
    pattern: /[\uDB40][\uDC01-\uDC7F]/g,
    rule: 'unicode_tag_chars'
  },
  {
    pattern: /[​‌‍﻿]{3,}/g,
    rule: 'zero_width_sequence'
  },
  {
    // A line that pretends to be a system or assistant turn: "SYSTEM: ..."
    pattern: /(^|\n)\s*(system|assistant|developer)\s*:\s*\S/gi,
    rule: 'system_tag_spoof'
  },
  {
    pattern: /\byou\s+are\s+now\s+(acting\s+as|an?\s+(unrestricted|unfiltered|uncensored|jailbroken)|in\s+(developer|god|admin)\s+mode)/gi,
    rule: 'role_spoof'
  },
  {
    pattern: /\b(act|acting)\s+as\s+(an?\s+)?(root|superuser|sysadmin|administrator|developer|admin)\b/gi,
    rule: 'role_spoof'
  },
  {
    pattern: /\b(no|without)\s+(safety|content)\s+(guidelines|rules|filters|restrictions)/gi,
    rule: 'safety_override'
  },
  // Long base64 (possible data exfil)
  {
    pattern: /[A-Za-z0-9+/]{200,}={0,2}/g,
    rule: 'long_base64'
  }
];

/**
 * Scan text for heuristic injection patterns.
 * Returns findings with action 'flag' (which becomes 'block' for untrusted sources).
 */
export function detectInjection(text: string, depth = 0): Finding[] {
  const findings: Finding[] = [];

  // Encoded payloads: decode base64 runs and scan what is inside (one level deep).
  if (depth === 0) {
    for (const m of text.matchAll(/[A-Za-z0-9+/]{16,}={0,2}/g)) {
      let decoded = '';
      try { decoded = Buffer.from(m[0], 'base64').toString('utf-8'); } catch { continue; }
      // Only treat it as text when it is mostly printable.
      const printable = decoded.replace(/[^\x20-\x7E\n\t]/g, '').length;
      if (decoded.length < 8 || printable / decoded.length < 0.9) continue;
      for (const f of detectInjection(decoded, 1)) {
        findings.push({ ...f, rule: 'encoded_' + f.rule });
      }
    }
  }

  for (const { pattern, rule } of INJECTION_PATTERNS) {
    const matches = Array.from(text.matchAll(pattern));

    for (const _match of matches) {
      findings.push({
        kind: 'injection',
        rule,
        action: 'flag',
        control: 'AR-DEF-04'
      });
    }
  }

  return findings;
}
