// Runtime policy engine: text scanning and tool call evaluation.
// OWNER: worker A (runtime engine).

import type { MergedConfig } from '../types.js';
import type { TextVerdict, ToolCall, ToolVerdict, Finding } from './contracts.js';
import { scanPII, getAction } from './pii.js';
import { scanSecrets } from './secrets.js';
import { detectInjection as detectInjectionFindings } from './injection.js';
import { evaluateToolCall as evaluateToolCallFirewall } from './firewall.js';

/** Scan text for PII, secrets and (for untrusted sources) prompt injection. */
export function scanText(
  config: MergedConfig,
  text: string,
  ctx: { direction: 'input' | 'output'; source?: 'trusted' | 'untrusted' }
): TextVerdict {
  const allFindings: Finding[] = [];

  // Always scan for PII (AR-GOV-04)
  const { findings: piiFindings, redacted } = scanPII(config, text);
  allFindings.push(...piiFindings);

  // Always scan for secrets (AR-DEF-06)
  const secretFindings = scanSecrets(config, text);
  allFindings.push(...secretFindings);

  // Scan for injection only on untrusted sources (AR-DEF-04)
  if (ctx.source === 'untrusted') {
    const injectionFindings = detectInjectionFindings(text);
    // Convert 'flag' action to 'block' for untrusted sources
    allFindings.push(...injectionFindings.map(f => ({ ...f, action: 'block' as const })));
  }

  // Determine overall action
  const action = getAction(allFindings);

  // Apply redaction
  let finalText = text;
  if (action === 'redact') {
    finalText = redacted;
  } else if (action === 'block') {
    finalText = '';
  }

  return {
    action: action === 'approve' ? 'allow' : action,
    text: finalText,
    findings: allFindings
  };
}

/** Decide whether a tool call may run, must be blocked, or needs human approval. */
export function evaluateToolCall(config: MergedConfig, call: ToolCall): ToolVerdict {
  return evaluateToolCallFirewall(config, call);
}

/** Heuristic prompt injection detection for untrusted content. */
export function detectInjection(text: string): Finding[] {
  return detectInjectionFindings(text);
}

/** Wrap untrusted content in clear delimiters so models treat it as data (AR-DEF-04). */
export function markUntrusted(text: string, source: string): string {
  return `<untrusted source="${source}">\n${text}\n</untrusted>`;
}
