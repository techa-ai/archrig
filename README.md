# ArchRig

Open framework for governing AI agents. Write one policy file and every AI gets the same rules. Where ArchRig sits in an agent's path, it checks each action before it runs and records every decision in a signed audit trail. See the table below for what is enforced on each AI.

ArchRig Core is open source under the Apache License 2.0. It runs on your own machines, works offline and sends no telemetry.

## What it does
- **One policy, every AI.** `archrig.yaml` compiles to instruction files for Claude Code, Codex (AGENTS.md), Gemini, GitHub Copilot and Cursor.
- **Enforcement, not just instructions.** A Claude Code hook, an MCP proxy and a model gateway for OpenAI and Anthropic APIs block denied tools, forbidden paths and commands, redact personal data and secrets, and scan untrusted tool results for prompt injection.
- **Every agent accounted for.** An AI agent register in `archrig.yaml` (owner, purpose, credentials by name, allowed tools, paths and models), task scoped tokens that narrow one job further, and per agent rate limits and token budgets at the gateway. `archrig agents verify` checks the register.
- **Watch: a screener that learns and acts.** `archrig watch --every 6h` reads public threat feeds (CISA known exploited vulnerabilities, OSV vulnerabilities and malware), scans your lockfiles, AI tool and MCP settings files, your email domains and their lookalikes, then acts: installs of packages listed as malware are blocked for every agent and assistant, lookalike phishing domains are written out for your email filter, and every finding goes to the signed ledger. It helps companies that run no AI agents at all. See [docs/WATCH.md](docs/WATCH.md).
- **People stay in charge.** Approvals that are used once, multi person approval, and a kill switch per agent, per team or for everyone.
- **Proof.** A hash chained, signed audit ledger with external checkpoints, claim checks ("tests pass" is checked against evidence), red teaming built from your own policy, and benchmarks on public datasets.
- **One console for many teams.** `archrig server` gives a signed policy registry (org and team layers can only tighten rules), a central ledger, a dashboard and OpenID Connect sign in.
- **Built for regulated and government use.** `archrig managed claude` locks the hook machine wide with Claude Code managed settings. `archrig siem forward` sends every decision to Splunk, Sentinel, syslog over TLS or OpenTelemetry in OCSF. Checkpoints can be signed with ECDSA P-384 in AWS KMS and timestamped by an RFC 3161 authority. Releases carry SLSA build provenance and a CycloneDX SBOM. The console ships with rate limits, lockout, an admin audit trail and a hardened container kit in `deploy/`.


## What is enforced, by AI

Instructions ask an agent to follow the rules. Enforcement stops it when it does not. ArchRig enforces where it sits in the path of an action.

| Agent | Rules written for it | Actions blocked before they run | MCP tools filtered | Model calls filtered |
| --- | --- | --- | --- | --- |
| Claude Code | Yes (CLAUDE.md, managed settings) | Yes, by the PreToolUse hook: tools, paths, commands, kill switch, approvals, Watch blocklist | Yes, when its MCP servers go through `archrig mcp-proxy` | Yes, when it calls the API through the gateway |
| Codex | Yes (AGENTS.md) | Not yet | Yes, when its MCP servers go through the proxy | Yes, when it calls the API through the gateway |
| Gemini CLI | Yes (GEMINI.md) | Not yet | Yes, through the proxy | No (Gemini API not proxied yet) |
| GitHub Copilot | Yes (copilot instructions) | Not yet | Yes, through the proxy | No |
| Cursor | Yes (.cursor/rules) | Not yet | Yes, through the proxy | No |
| Your own agents | Yes | Yes, when they call `evaluateToolCall` or the gateway | Yes, through the proxy | Yes, OpenAI and Anthropic APIs through the gateway |

For production, run agents where their only route to tools and models is through ArchRig, and keep the operating system sandbox on. ArchRig decisions are a control layer, not a replacement for isolation.

## Quick start
ArchRig is not on npm yet. Build it once, then install it into your project:
```bash
git clone https://github.com/techa-ai/archrig && cd archrig
npm ci && npm run build && (cd packages/core && npm pack)
cd /path/to/your/project
npm install --save-dev /path/to/archrig/packages/core/archrig-0.4.1.tgz
cp node_modules/archrig/examples/archrig.yaml .   # then edit it
npx archrig build
```
`archrig build` writes instruction files for each AI (CLAUDE.md, AGENTS.md, GEMINI.md, Copilot and Cursor rules). If you already have one of those files, your text is kept and ArchRig adds its own block. It also registers the Claude Code hook in `.claude/settings.json`, so from the next Claude Code session every tool call is checked against your policy before it runs. Inside a git repository it adds pre-commit and pre-push checks, without replacing hooks you already have.

Try the hook by hand:
```bash
echo '{"session_id":"s1","tool_name":"Read","tool_input":{"file_path":".env"},"cwd":"'$PWD'","hook_event_name":"PreToolUse"}' | npx archrig hook claude
# {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",...}}
```
For other agents and APIs, put `archrig mcp-proxy` in front of MCP servers and point model clients at `archrig gateway`. Every command has `--help`.

Run the tests: `npm test` in the clone.

Full docs: https://archrig.com/docs. Live console demo: https://demo.archrig.com. Signed test evidence: https://archrig.com/evidence.

## Repository
- `packages/core` CLI, enforcement points, ledger, console server and tests
- `spec` the framework, controls, threat model and standards mapping
- `deploy` hardened container, Docker Compose and Kubernetes files for self hosting
- `docs` supply chain verification and managed settings rollout

## Support and hosting
Core is free forever. Techa offers a managed console, guided setup and support with an SLA: https://archrig.com/pricing.

## Licence
Apache License 2.0. See LICENSE and NOTICE. "ArchRig" is a trademark of Techa Pty Ltd.
