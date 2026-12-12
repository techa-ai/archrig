// Rate and resource limits for model calls through the gateway (ISM-2090, ISM-2091).
//
// Per agent: requests per minute (sliding window), requests in flight, model tokens per UTC day,
// and a cap on max_tokens per request. Daily token use is saved to .archrig/gateway-usage.json so
// a restart does not reset a budget.

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'fs';
import { dirname } from 'path';
import type { AgentLimits } from '../identity/register.js';

export interface LimitDecision {
  ok: boolean;
  /** HTTP status to answer with when not ok. */
  status?: number;
  reason?: string;
  retryAfterSeconds?: number;
}

interface Usage {
  date: string;
  tokens: Record<string, number>;
}

export class GatewayLimiter {
  private windows = new Map<string, number[]>();
  private inFlight = new Map<string, number>();
  private usage: Usage;

  constructor(private usagePath: string, private now: () => number = Date.now) {
    this.usage = { date: this.day(), tokens: Object.create(null) };
    try {
      if (existsSync(usagePath)) {
        const saved = JSON.parse(readFileSync(usagePath, 'utf-8')) as Usage;
        if (saved.date === this.day() && saved.tokens && typeof saved.tokens === 'object') {
          this.usage = { date: saved.date, tokens: Object.assign(Object.create(null), saved.tokens) };
        }
      }
    } catch { /* a damaged usage file starts a fresh day; the ledger keeps the real record */ }
  }

  private day(): string {
    return new Date(this.now()).toISOString().slice(0, 10);
  }

  private rollDay(): void {
    if (this.usage.date !== this.day()) this.usage = { date: this.day(), tokens: Object.create(null) };
  }

  /** Check limits before a request and, when allowed, count it as started. Call finish() after. */
  begin(agent: string, limits: AgentLimits): LimitDecision {
    this.rollDay();
    const t = this.now();
    if (limits.tokens_per_day !== undefined && (this.usage.tokens[agent] ?? 0) >= limits.tokens_per_day) {
      const midnight = Date.parse(this.usage.date + 'T00:00:00Z') + 86_400_000;
      return { ok: false, status: 429, reason: `Daily token budget of ${limits.tokens_per_day} used`, retryAfterSeconds: Math.ceil((midnight - t) / 1000) };
    }
    if (limits.max_concurrent !== undefined && (this.inFlight.get(agent) ?? 0) >= limits.max_concurrent) {
      return { ok: false, status: 429, reason: `${limits.max_concurrent} requests already in flight`, retryAfterSeconds: 1 };
    }
    if (limits.requests_per_minute !== undefined) {
      const recent = (this.windows.get(agent) ?? []).filter((x) => x > t - 60_000);
      if (recent.length >= limits.requests_per_minute) {
        this.windows.set(agent, recent);
        return { ok: false, status: 429, reason: `Rate limit of ${limits.requests_per_minute} requests per minute`, retryAfterSeconds: Math.max(1, Math.ceil((recent[0] + 60_000 - t) / 1000)) };
      }
      recent.push(t);
      this.windows.set(agent, recent);
    }
    this.inFlight.set(agent, (this.inFlight.get(agent) ?? 0) + 1);
    return { ok: true };
  }

  /** Record the end of a request and the model tokens it used. */
  finish(agent: string, tokensUsed: number): void {
    this.inFlight.set(agent, Math.max(0, (this.inFlight.get(agent) ?? 1) - 1));
    if (!(tokensUsed > 0)) return;
    this.rollDay();
    this.usage.tokens[agent] = (this.usage.tokens[agent] ?? 0) + tokensUsed;
    try {
      mkdirSync(dirname(this.usagePath), { recursive: true });
      const tmp = `${this.usagePath}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify(this.usage), { mode: 0o600 });
      renameSync(tmp, this.usagePath);
    } catch { /* usage is also in the ledger; a failed save must not fail the request */ }
  }

  tokensToday(agent: string): number {
    this.rollDay();
    return this.usage.tokens[agent] ?? 0;
  }
}

/**
 * Cap max_tokens on a request body in place. Returns the cap applied, or undefined when no cap.
 * OpenAI uses max_completion_tokens (newer) or max_tokens; Anthropic requires max_tokens.
 */
export function capOutputTokens(body: Record<string, unknown>, isOpenAI: boolean, cap?: number): number | undefined {
  if (cap === undefined) return undefined;
  const keys = isOpenAI ? ['max_completion_tokens', 'max_tokens'] : ['max_tokens'];
  let set = false;
  for (const k of keys) {
    if (typeof body[k] === 'number') {
      body[k] = Math.min(body[k] as number, cap);
      set = true;
    }
  }
  if (!set) body[isOpenAI ? 'max_completion_tokens' : 'max_tokens'] = cap;
  return cap;
}

/** Total model tokens from an upstream usage object (OpenAI or Anthropic). */
export function totalTokens(usage: Record<string, unknown> | undefined): number {
  if (!usage) return 0;
  const n = (k: string) => (typeof usage[k] === 'number' ? (usage[k] as number) : 0);
  return n('prompt_tokens') + n('completion_tokens') + n('input_tokens') + n('output_tokens')
    + n('cache_creation_input_tokens') + n('cache_read_input_tokens');
}

/**
 * Reads token usage out of a server sent event stream as it passes through.
 * Anthropic: input in message_start, output (running total) in message_delta.
 * OpenAI: a final chunk with usage, sent when stream_options.include_usage is true.
 */
export class StreamUsage {
  private buf = '';
  private input = 0;
  private output = 0;

  feed(chunk: string): void {
    this.buf += chunk;
    let i: number;
    while ((i = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, i).trim();
      this.buf = this.buf.slice(i + 1);
      if (!line.startsWith('data:')) continue;
      const data = line.slice(5).trim();
      if (!data.startsWith('{')) continue;
      try {
        const ev = JSON.parse(data);
        if (ev?.type === 'message_start' && ev.message?.usage) {
          const u = ev.message.usage;
          this.input = (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0);
          this.output = u.output_tokens ?? 0;
        } else if (ev?.type === 'message_delta' && ev.usage) {
          if (typeof ev.usage.output_tokens === 'number') this.output = ev.usage.output_tokens;
        } else if (ev?.usage && typeof ev.usage.prompt_tokens === 'number') {
          this.input = ev.usage.prompt_tokens;
          this.output = ev.usage.completion_tokens ?? 0;
        }
      } catch { /* not JSON: ignore */ }
    }
  }

  total(): number {
    return this.input + this.output;
  }
}
