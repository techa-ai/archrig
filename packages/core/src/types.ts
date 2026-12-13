// Generated types for ArchRig configuration

export interface ArchRigConfig {
  org: {
    name: string;
    id?: string;
  };
  layers?: {
    org?: Layer;
    department?: Layer;
    agent?: Layer;
  };
  tools?: {
    allow?: string[];
    deny?: string[];
  };
  paths?: {
    forbidden?: string[];
  };
  commands?: {
    allowed?: string[];
  };
  data?: {
    pii?: {
      /** Built-in email, card, SSN, phone and IBAN detection. Default true. */
      builtins?: boolean;
      rules?: PIIRule[];
    };
    secrets?: {
      patterns?: string[];
    };
  };
  approvals?: {
    actions?: ApprovalAction[];
    /** Tool name patterns (glob with *) that always need human approval. */
    tools?: string[];
    /** Distinct approvers needed, never the requester. Default 1. */
    min_approvers?: number;
  };
  /** Approved sources for grounding (AR-GND-01). Paths or globs relative to the repo. */
  sources?: {
    approved?: string[];
  };
  /** Per-agent identity (AR-DEF-01, AR-DEF-02). */
  identity?: {
    /** Token lifetime in minutes, at most 60. Default 60. */
    token_ttl_minutes?: number;
    /** When true, the gateway and MCP proxy reject calls without a valid agent token. */
    required?: boolean;
    /** When true, agents with no entry in the AI agent register (agents:) are refused everywhere. */
    registered_only?: boolean;
  };
  /** Runtime gateway between agents and model APIs. */
  /** AI agent register (ISM-2134, ISM-2135): owner, purpose, credentials and permissions per agent. */
  agents?: import('./identity/register.js').AgentEntry[];
  gateway?: {
    port?: number;
    /** Rate and resource limits per agent (ISM-2090, ISM-2091). Register entries can only tighten them. */
    limits?: import('./identity/register.js').AgentLimits;
    upstreams?: {
      openai?: string;
      anthropic?: string;
    };
  };
  /** Audit ledger location and anchors (AR-WCH-01, ledger anchoring). */
  /** Hosted policy registry (AR-CHG). Layers pulled from it are signed and tighten-only. */
  registry?: {
    url?: string;
    org?: string;
    team?: string;
    /** ed25519 public key (PEM or base64) that must have signed every pulled policy. */
    public_key?: string;
  };
  /** Single sign-on for approvers and agents (OIDC). */
  sso?: {
    issuer?: string;
    client_id?: string;
    audience?: string;
    /** Only these groups (from the ID token groups claim) may approve. Empty means any signed-in user. */
    approver_groups?: string[];
    /** When true, approvals must carry a verified SSO identity. */
    required?: boolean;
    /** Workload identity: external OIDC tokens (for example GitHub Actions) exchanged for ArchRig agent tokens. */
    agent_issuers?: { issuer: string; audience: string; subject_pattern: string; agent: string }[];
  };
  /** Model based detection of injection and data leaks, a second stage after the pattern rules. */
  detection?: {
    /** Extra detectors run on untrusted text (MCP results, tool results). Any flag blocks. */
    providers?: import('./detectors/types.js').DetectorConfig[];
    model?: {
      provider?: 'anthropic' | 'openai-compatible';
      model?: string;
      base_url?: string;
      /** Name of the env var holding the key. Never put the key itself in config. */
      api_key_env?: string;
      /** 0 to 1. Block when the model's risk score is at or above this. Default 0.7. */
      threshold?: number;
      /** What to do when the model cannot be reached. Default 'closed' (block). */
      on_error?: 'open' | 'closed';
      timeout_ms?: number;
    };
  };
  redteam?: {
    /** Fail the run when fewer than this share of attacks are stopped (0 to 1). Default 1. */
    min_block_rate?: number;
  };
  dashboard?: {
    port?: number;
  };
  ledger?: {
    /** Central ledger collector, for example https://console.archrig.com. */
    central?: { url?: string; source?: string };
    path?: string;
    /** Directories or files outside the repo where signed checkpoints are written. */
    anchors?: string[];
  };
  control?: {
    /** Hosted control plane URL (for kill switch and approvals from console). */
    url: string;
    /** Team identifier for this repo, same as ledger.central.source. */
    source: string;
    /** Request timeout in milliseconds. Default 1500. */
    timeout_ms?: number;
    /** Cache TTL in seconds for remote state. Default 5. */
    cache_seconds?: number;
    /** Behavior when control plane is unreachable: 'last-known' uses cached state, 'closed' treats as killed. Default 'last-known'. */
    on_unreachable?: 'last-known' | 'closed';
  };
  gates?: {
    spec?: Gate;
    plan?: Gate;
    build?: Gate;
    test?: Gate;
    review?: Gate;
    release?: Gate;
  };
  change?: {
    eval?: {
      command?: string;
    };
    canary?: {
      percent?: number;
    };
  };
  /** enforce (default) blocks; report records what would be blocked and lets it run, for a safe rollout. */
  enforcement?: 'enforce' | 'report';
  watch?: {
    screener?: import('./watch/types.js').ScreenerConfig;
    alerts?: {
      cost_threshold?: number;
      error_rate?: number;
      false_claim_rate?: number;
    };
  };
  defend?: {
    untrusted_sources?: string[];
    sandbox?: boolean;
  };
}

export interface Layer {
  tools?: {
    allow?: string[];
    deny?: string[];
  };
  paths?: {
    forbidden?: string[];
  };
  approvals?: {
    actions?: ApprovalAction[];
  };
}

export interface PIIRule {
  pattern: string;
  action: 'block' | 'redact' | 'approve';
  description?: string;
}

export type ApprovalAction = 'payment' | 'delete' | 'send' | 'deploy';

export interface Gate {
  checks?: GateCheck[];
}

export interface GateCheck {
  name: string;
  command: string;
  required?: boolean;
}

export interface MergedConfig extends ArchRigConfig {
  _mergeErrors?: string[];
  /** Packages ArchRig Watch has learned are malicious (.archrig/watch/blocklist.json). */
  _watchBlocklist?: import('./watch/types.js').Blocklist;
}

export interface CheckResult {
  passed: boolean;
  errors: string[];
  warnings: string[];
}

export interface LedgerEntry {
  timestamp: string;
  event: string;
  data: Record<string, unknown>;
  hash: string;
  previousHash: string;
}
