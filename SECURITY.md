# Security policy

This file says how to report a problem and what ArchRig Core 0.4 does and does not protect against.

## Reporting a vulnerability

Email security@archrig.com with steps to reproduce. Please do not open a public issue. We aim to acknowledge reports within 3 working days and to agree a fix and disclosure date with you. We do not yet run a paid bug bounty.

## Supported versions

Security fixes go into the latest minor release (currently 0.4).

## What ArchRig enforces

| Enforcement point | What it stops | Bypass risk |
|---|---|---|
| Claude Code PreToolUse hook (`archrig hook claude`) | Denied tools, forbidden paths, commands outside the allow list, chained shell commands, secrets in arguments; asks a human for approval actions; obeys the kill switch, including one set on the console | A user who edits `.claude/settings.json` can remove the project hook. `archrig managed claude` generates managed settings that lock it machine wide (see docs/MANAGED_DEPLOYMENT.md); a local administrator can still change those. |
| MCP proxy (`archrig mcp-proxy`) | Same tool rules for any MCP client; pins the downstream tool manifest; hides poisoned tool descriptions; scans tool results as untrusted | Only covers tools reached through the proxy. |
| Gateway (`archrig gateway`) | Redacts personal data and blocks secrets in prompts, streaming included; scans tool results for injection; strips denied tool calls from model replies; holds approval actions | Only covers traffic sent through it. |
| Detectors (`detection.providers`) | Pattern rules plus an optional local model and optional cloud detectors; any flag blocks; a detector that fails blocks unless `on_error: open` | Detection is statistical. See the published benchmarks for measured catch and false alarm rates. |
| Policy registry | Org and team layers are signed and can only tighten the repo policy; a missing or changed layer blocks all actions | Holds only while the registry signing key is protected. |
| Audit ledger | Hash chained entries with signed checkpoints; the console refuses gaps and flags forks | Holds only if checkpoints and the private key are out of reach of whoever can write the ledger. |
| Console control (`control:`) | Stop and approve from one console; `on_unreachable: closed` stops all actions when the console cannot be reached | `last-known` keeps the last answer during an outage, by design. |

Instruction files (CLAUDE.md, AGENTS.md, GEMINI.md, Copilot and Cursor rules) guide the model. They are not enforcement.

## Known limits

- Prompt injection and personal data detection reduce risk; they do not remove it.
- Without SSO, approver names are local and anyone with shell access to the repo can approve. Configure `sso` with `required: true` for production.
- Keys live in `.archrig/keys` (mode 0600) or environment variables. Use a secret manager in production.
- Demo mode (`ARCHRIG_DEMO_MODE=1`) lets anyone act without signing in. Never use it with real data.
- ArchRig holds no certifications (no SOC 2, FedRAMP or IRAP) yet.

## Supply chain

ArchRig packages published to npm include cryptographic signatures proving what source commit built them. Every release includes:

- SLSA Build L2 provenance attestations for the package tarball and SBOM
- Sigstore signatures verifiable with `gh attestation verify`
- npm provenance statements verifiable with `npm audit signatures`

All GitHub Actions workflows pin actions to commit SHAs and run on GitHub hosted infrastructure. CodeQL, OpenSSF Scorecard, Dependabot and dependency review run automatically.

See [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md) for verification steps, reproducible build instructions, and what SLSA Build L2 means.
