# ArchRig

Open framework for governing AI agents. Write one policy file. Every agent follows it, every action is checked, and every decision is recorded in a signed audit trail.

ArchRig Core is open source under the Apache License 2.0. It runs on your own machines, works offline and sends no telemetry.

## What it does
- **One policy, every AI.** `archrig.yaml` compiles to instruction files for Claude Code, Codex (AGENTS.md), Gemini, GitHub Copilot and Cursor.
- **Enforcement, not just instructions.** A Claude Code hook, an MCP proxy and a model gateway for OpenAI and Anthropic APIs block denied tools, forbidden paths and commands, redact personal data and secrets, and scan untrusted tool results for prompt injection.
- **People stay in charge.** Approvals that are used once, multi person approval, and a kill switch per agent, per team or for everyone.
- **Proof.** A hash chained, signed audit ledger with external checkpoints, claim checks ("tests pass" is checked against evidence), red teaming built from your own policy, and benchmarks on public datasets.
- **One console for many teams.** `archrig server` gives a signed policy registry (org and team layers can only tighten rules), a central ledger, a dashboard and OpenID Connect sign in.

## Quick start
```bash
cd packages/core && npm install && npm run build
cp examples/archrig.yaml ./archrig.yaml   # then edit it
npx archrig build       # write instruction files for every AI
npx archrig check       # check the repo against the policy
```
Full docs: https://archrig.com/docs. Live console demo: https://demo.archrig.com. Signed test evidence: https://archrig.com/evidence.

## Repository
- `packages/core` CLI, enforcement points, ledger, console server and tests
- `spec` the framework, controls, threat model and standards mapping

## Support and hosting
Core is free forever. Techa offers a managed console, guided setup and support with an SLA: https://archrig.com/pricing.

## Licence
Apache License 2.0. See LICENSE and NOTICE. "ArchRig" is a trademark of Techa Pty Ltd.
