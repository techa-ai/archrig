// Pluggable detectors (AR-DEF-04). OWNER: lead (contract), worker P (cloud providers).
// A detector looks at one piece of untrusted text and says whether it is an attack or a leak.
// Keys are never in config: each provider names the env var that holds its key.

export type DetectorType =
  | 'patterns'              // ArchRig built in rules, always local
  | 'local-model'           // open weights classifier run on this machine (default protectai/deberta-v3-base-prompt-injection-v2)
  | 'lakera'                // Lakera Guard API
  | 'azure-prompt-shields'  // Azure AI Content Safety Prompt Shields
  | 'bedrock-guardrails'    // AWS Bedrock ApplyGuardrail
  | 'model-armor'           // Google Cloud Model Armor
  | 'presidio';             // Microsoft Presidio analyzer (self hosted HTTP)

export interface DetectorConfig {
  type: DetectorType;
  /** 0 to 1. Flag when the score is at or above this. Default 0.5. */
  threshold?: number;
  /** What to do when the provider fails. Default 'closed' (treat as an attack). */
  on_error?: 'open' | 'closed';
  timeout_ms?: number;
  /** local-model: Hugging Face model id. */
  model?: string;
  /** Cloud providers: endpoint or base URL. */
  endpoint?: string;
  /** Name of the env var that holds the key or token. */
  api_key_env?: string;
  /** bedrock-guardrails */
  guardrail_id?: string;
  guardrail_version?: string;
  region?: string;
  /** model-armor: projects/<p>/locations/<l>/templates/<t> */
  template?: string;
  /** presidio: entity types to treat as leaks, for example ["CREDIT_CARD", "EMAIL_ADDRESS"]. */
  entities?: string[];
}

export interface DetectorVerdict {
  /** Score is at or above the threshold (or the provider failed with on_error closed). */
  flagged: boolean;
  /** 0 to 1 risk score. */
  score: number;
  /** What was found, for example ["injection"] or ["pii:EMAIL_ADDRESS"]. Never the matched text. */
  categories: string[];
  /** Set when the provider failed. */
  error?: string;
  latencyMs: number;
}

export interface Detector {
  name: DetectorType;
  kind: 'injection' | 'pii' | 'both';
  detect(text: string): Promise<DetectorVerdict>;
}

/** Injected fetch for tests. */
export type FetchLike = typeof fetch;
