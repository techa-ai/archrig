// ArchRig Watch: an automated screener. It learns about new threats from public feeds,
// scans the places attackers aim at, and acts on what it finds. Every action only tightens.

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type WatchKind =
  | 'malicious_package'   // a dependency is listed as malware (OSV MAL entries)
  | 'vulnerable_package'  // a dependency has a published vulnerability
  | 'exploited_software'  // software you run is on the CISA known exploited list
  | 'secret_in_agent_config' // a plain text key in an AI tool or MCP settings file
  | 'email_spoofing'      // SPF or DMARC missing or not enforced, so anyone can send as you
  | 'lookalike_domain'    // a registered domain one typo from yours, a phishing staple
  | 'feed_error'          // a feed could not be read; the run fails
  | 'scan_error';         // a lockfile or SBOM could not be parsed; its packages were not checked

export interface WatchFinding {
  kind: WatchKind;
  severity: Severity;
  /** What it is about: package@version, a domain, a file, a product. */
  subject: string;
  /** Plain words: what was found. Never a secret value. */
  detail: string;
  /** Advisory or CVE ids. */
  refs: string[];
  /** What Watch did about it. */
  action: 'blocked' | 'listed' | 'alerted';
  /** What a person should do next. */
  fix?: string;
}

export interface SoftwareItem { vendor: string; product: string }

export interface ScreenerConfig {
  /** Your email domains, checked for spoofing protection and lookalikes. */
  domains?: string[];
  /** Software you run, matched against the CISA known exploited list. */
  software?: SoftwareItem[];
  /** Extra SBOM files to read, besides any *.cdx.json, *.spdx.json, bom.json or sbom.json in the repository. */
  sboms?: string[];
  /** Turn off a check. All are on by default. */
  checks?: { packages?: boolean; exploited?: boolean; agent_configs?: boolean; email?: boolean; lookalikes?: boolean };
  /** Block installs of packages listed as malicious. Default true. */
  block_malicious?: boolean;
}

export interface Dependency {
  /** OSV ecosystem (npm, PyPI, Maven, Go, Debian:12, Alpine:v3.20, ...), or 'unsupported' when Watch cannot check it yet. */
  ecosystem: string; name: string; version: string; source: string;
  /** Package URL from an SBOM; OSV reads it directly for language packages. */
  purl?: string;
  /** Container image the package was found in, from the SBOM. */
  image?: string;
  /** An operating system package of a container image. */
  os?: boolean;
}

/** Packages Watch has learned are malicious. '*' means every version. */
export interface Blocklist {
  updated: string;
  packages: Array<{ ecosystem: 'npm' | 'PyPI'; name: string; versions: string[] | '*'; refs: string[] }>;
}

export interface WatchReport {
  ranAt: string;
  learned: { kevEntries: number; advisoriesChecked: number; feedErrors: number };
  scanned: { dependencies: number; notChecked?: number; images?: string[]; agentConfigs: number; domains: number; lookalikesTried: number };
  findings: WatchFinding[];
}

export type Fetcher = (url: string, init?: { method?: string; body?: string; headers?: Record<string, string> }) => Promise<{ ok: boolean; status: number; json(): Promise<any> }>;

export interface Resolver {
  txt(name: string): Promise<string[]>;
  mx(name: string): Promise<string[]>;
  a(name: string): Promise<string[]>;
}
