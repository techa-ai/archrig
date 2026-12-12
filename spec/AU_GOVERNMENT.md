# ArchRig for Australian Government agencies

For agency CISOs, IRAP assessors and architects. ArchRig is an open source (Apache 2.0) framework from Techa Pty Ltd, an Australian company, for governing AI agents. The same product serves any organisation; this document maps it to Australian Government requirements.

**Status.** ArchRig has not been IRAP assessed and holds no certification. Nothing here says a control is met. Whether a system using ArchRig is suitable for OFFICIAL: Sensitive or PROTECTED information is decided by the agency and its IRAP assessor.

## Why this matters now

The ISM now has controls written for AI agents. Between September 2025 and September 2026 ASD added controls that require human approval before high impact AI actions (ISM-2113), a unique identity for each AI agent (ISM-2133), agentic AI limited to the minimum tools (ISM-2156), external content treated as untrusted (ISM-2158), and central logging of every tool call an agent makes (ISM-2159). All of them are in the OFFICIAL: Sensitive and PROTECTED baselines. These are the controls ArchRig was built for.

## ISM mapping

[AU_GOVERNMENT_ISM.md](AU_GOVERNMENT_ISM.md) maps 27 ISM controls (release 2026.09.4) to ArchRig, with the ISM statement quoted from ASD's OSCAL catalog, the baselines it belongs to, how ArchRig helps, the code that does it, and what the agency still has to do. `spec/tools/ism_map.py` rebuilds the table from the official files, so an assessor can check every statement.

Areas covered: AI agents (14 controls), event logging (5), privileged access (1), software supply chain (3), cryptography (2), web application (2).

## Essential Eight

ArchRig is not an Essential Eight tool, and the Essential Eight applies to the whole environment. Two mapped controls sit in the Essential Eight baselines (from ASD's OSCAL profiles for ML2 and ML3):

| Control | Strategy | How ArchRig helps |
|---|---|---|
| ISM-1509 Privileged access events are centrally logged | Restrict administrative privileges | Every console admin action is recorded with the person, address and outcome |
| ISM-1815 Event logs are protected from unauthorised modification and deletion | Restrict administrative privileges, and others that rely on event logs | Hash chained ledger with signed, externally anchored checkpoints detects any change |

The allow lists for agent tools and commands work like application control for agents, but they are not application control as the Essential Eight defines it (executables on workstations and servers).

## Setting up ArchRig for OFFICIAL: Sensitive or PROTECTED systems

Each step uses a command or file that exists in this repository.

1. **Install from source, offline if needed.** Build on a connected machine, carry the tarball across, install with `npm install -g ./archrig-<version>.tgz`. For releases from v0.5.0, check the package first with `gh attestation verify archrig-<version>.tgz --repo techa-ai/archrig` ([SUPPLY_CHAIN.md](../docs/SUPPLY_CHAIN.md)).
2. **Lock the hook on every developer machine.** `archrig managed claude --out managed-settings.json`, deployed with Jamf, Intune or configuration management; check with `archrig managed verify` ([MANAGED_DEPLOYMENT.md](../docs/MANAGED_DEPLOYMENT.md)).
3. **Use ASD approved signatures.** `archrig ledger anchor --signer p384` or `--signer kms --kms-key <key> --kms-region ap-southeast-2`. Keep the anchor directory outside the repository and give verifiers the public key from `archrig ledger pubkey`.
4. **Add trusted time.** `--tsa <agency or internal TSA URL> --tsa-cert <TSA certificate>` on `archrig ledger anchor`.
5. **Send everything to the agency SIEM.** `archrig siem forward --sink syslog-tcp --tls --url tcp://siem.agency:6514 --follow`, or Splunk HEC, a webhook or OTLP. Tokens come from environment variables only.
6. **Keep the AI agent register in the policy.** List every agent under `agents:` in `archrig.yaml` with owner, purpose, credentials (names only) and the tools, paths and models it may use; set `identity.registered_only: true` so unregistered agents are refused (the gateway then accepts only signed agent tokens). Run `archrig agents verify` on a schedule.
7. **Scope each task.** Issue a token per task, for example `archrig identity issue --agent release-bot --task REL-7 --tools Read,Edit --paths "docs/**" --ttl 30`, and pass it as `ARCHRIG_AGENT_TOKEN`. The call must fit the policy, the register entry and the task.
8. **Limit model use.** Set `gateway.limits` (requests per minute, requests in flight, tokens per day, max output tokens); register entries can only tighten them.
9. **Run the console inside the agency network** with the hardened kit in `deploy/` (non root, read only filesystem, no shell, single writer), OIDC sign in to the agency identity provider, and `ARCHRIG_TRUSTED_PROXY=1` behind one reverse proxy.
10. **Check it.** `archrig ledger verify --trusted-keys <file> --tsa-cert <file>`, `archrig redteam`, and `npm test` in a source checkout.

ArchRig sends no telemetry and needs no internet access at run time. Model traffic goes only where the agency points the gateway.

## Shared responsibility

| Area | ArchRig | Agency | Hosting provider |
|---|---|---|---|
| Agent policy | Enforces tools, paths, commands, approvals, kill switch | Writes the policy and decides what is high impact | |
| Agent identity | Scoped short lived agent tokens, task scopes, the AI agent register and its verification (ISM-2134, ISM-2135, ISM-2157) | Fills in and reviews the register; issues task tokens from its workflow | |
| Logging | Hash chained ledger, central collector, SIEM forwarding | Runs the SIEM, retention (ISM-1988: at least 12 months, searchable), monitoring | Storage durability |
| Keys | P-384 signing locally, in AWS KMS, or in an on premises HSM over PKCS#11 (`--signer pkcs11`, key never leaves the HSM, PIN only from the environment) | Key custody, rotation, distributing public keys | KMS or HSM service |
| Console | Hardened server and container kit | Network placement, TLS, identity provider, patching the host | Host security |
| Classification | | Decides what data agents may handle | Hosting Certification Framework status; check the current list at hostingcertification.gov.au |

## Evidence an assessor can rerun

| Question | Evidence |
|---|---|
| Do the controls work? | `npm test` (over 600 tests), tests in `packages/core/tests/` named after each feature |
| Is the agent register kept and checked? | `archrig agents verify`; each run is recorded in the ledger as `register_verified` |
| Can the hook be bypassed? | `packages/core/tests/firewall-*.test.ts` (fuzzing with a 100 percent block requirement), [SECURITY.md](../SECURITY.md) for known limits |
| Is the audit trail intact? | `archrig ledger verify` with trusted keys and TSA certificate |
| Is the software what it claims? | `gh attestation verify`, the CycloneDX SBOM on each release from v0.5.0 |
| What does it attack itself with? | `archrig redteam` builds attacks from the agency's own policy |

## What ArchRig does not do yet

These are real gaps an assessor is likely to raise.

1. **Limits cover only traffic through the gateway.** Model calls that bypass the gateway are not rate limited or budgeted, and compute limits for self hosted models (ISM-2091) belong to the hosting platform. Rate counters are per gateway process; run one gateway per agent pool or accept per instance limits.
2. **Task scopes need tokens.** Task scoped authorisation (ISM-2157) applies when the agent runs with a task token; sessions without one fall back to the register entry and org policy.
3. **Detection is heuristic.** Prompt injection detection (ISM-1924, ISM-2158) misses some attacks; the published benchmarks show how many.
4. **Defaults are not government defaults.** ed25519 signing is the default for compatibility and is not ASD approved; agencies must choose P-384.
5. **No independent assessment** of ArchRig itself.

PSPF and the DTA policy for the responsible use of AI in government are not mapped here yet.
