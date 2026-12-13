# ArchRig Framework v0.1

## Purpose

ArchRig is the enterprise framework for agentic deployments. It provides a unified control plane for AI agents across any vendor (Claude, Gemini, ChatGPT, Copilot, Cursor, open models). Define your governance rules once. Every agent follows them.

## Scope

ArchRig applies to:
- Conversational agents (chat assistants, copilots)
- Autonomous agents (workflow automation, decision systems)
- Code assistants (IDEs, pull request reviewers)
- Multi-agent systems (orchestrated swarms)

The framework works with any AI vendor. It is vendor neutral.

## Core principle: verified output

No vendor can make models never hallucinate. ArchRig checks the claims it can check against evidence (a test ran and passed, a file or function exists, a change is in the diff, a quote appears in a cited source) and blocks or escalates claims that fail. Claims outside those types are not verified, and ArchRig says so rather than passing them. The system measures the false claim rate on checked claims.

## Architecture

Agents connect through the ArchRig Gateway:

```
Agents (any AI) -> ArchRig Gateway -> models, tools, data
```

Around the gateway:
- Policy Registry (central rule store)
- Verifier (checks claims against sources)
- Monitor (traces every call and decision)
- Audit Ledger (append-only, hash chained)
- Kill Switch (stops agents immediately)

Git holds change management. A single `archrig.yaml` file compiles to MCP server tools, OpenAPI tool specs, instruction files (CLAUDE.md, AGENTS.md, GEMINI.md, .github/copilot-instructions.md, .cursor/rules), gateway config, git hooks and CI checks.

## The seven pillars

### 1. Ground

**Goal:** Agents answer only from approved sources and check that APIs, packages, and files exist.

**Required controls:**
- AR-GND-01: Every agent has a declared source list (documents, APIs, databases, file trees)
- AR-GND-02: Agents cite the source for each claim (document name, API endpoint, file path)
- AR-GND-03: Agents check that referenced code artifacts exist before recommending them
- AR-GND-04: Unapproved sources are blocked at the gateway
- AR-GND-05: Source changes trigger re-evaluation of dependent agents

**Evidence:** Source registry, citation logs, blocked request logs, pre-action existence checks in traces.

**Point tool category:** Retrieval systems (vector stores, knowledge graphs), API registries.

### 2. Verify

**Goal:** A separate checker tests each claim against the source before any action. Agents abstain or hand off when unverifiable.

**Required controls:**
- AR-VRF-01: Every action has a verification step (automated check or human approval)
- AR-VRF-02: Verifier is separate from the agent (different model or rule engine)
- AR-VRF-03: Agents abstain with "cannot verify" rather than guessing
- AR-VRF-04: Verification failures are logged with the original claim and source
- AR-VRF-05: False claim rate is measured per agent and per source

**Evidence:** Verification logs, abstention logs, false claim rate reports, verifier independence proof.

**Point tool category:** Fact checking systems, hallucination detection, claim validators.

### 3. Govern

**Goal:** Central guardrail registry with layered policies. Lower layers may tighten rules but never loosen them.

**Required controls:**
- AR-GOV-01: Policy hierarchy (organization, department, team, agent)
- AR-GOV-02: Child policies can only add restrictions, not remove them
- AR-GOV-03: Allowed tools, data sources, and spend limits are declared per layer
- AR-GOV-04: PII handling rules (redact, mask, block) are enforced at the gateway
- AR-GOV-05: Banned topics and sensitive domains are blocked
- AR-GOV-06: Policy changes are versioned and require approval
- AR-GOV-07: Every agent request is matched against the full policy stack

**Evidence:** Policy registry, inheritance logs, blocked request logs, policy change audit trail.

**Point tool category:** Guardrail systems, PII detection, content filters.

### 4. Change

**Goal:** Prompts, models, tools, rules and sources are versioned. Changes go through review, eval gate, canary, then full rollout. Auto rollback on failure.

**Required controls:**
- AR-CHG-01: Every change (prompt, model, tool, rule, source) is in version control
- AR-CHG-02: Changes require pull request review before merge
- AR-CHG-03: Automated evals gate deployment (accuracy, safety, performance)
- AR-CHG-04: Canary deployment to 5% traffic before full rollout
- AR-CHG-05: Automatic rollback when error rate or false claim rate exceeds threshold
- AR-CHG-06: Model version changes are treated as code changes (eval and canary required)
- AR-CHG-07: Rollback capability is tested quarterly

**Evidence:** Git commit history, PR approvals, eval results, canary traffic logs, rollback tests.

**Point tool category:** Eval frameworks, A/B testing platforms, deployment systems.

### 5. Gate

**Goal:** Staged lifecycle for agentic SDLC. The server runs checks itself. Git hooks and CI enforce rules even when an agent skips the tools.

**Required controls:**
- AR-GAT-01: Agents follow staged lifecycle (spec, plan, build, test, review, release)
- AR-GAT-02: Pre-commit hooks validate before code enters version control
- AR-GAT-03: CI runs full test suite on every commit
- AR-GAT-04: Agents cannot bypass lifecycle stages
- AR-GAT-05: Server side checks duplicate agent side checks
- AR-GAT-06: Release gates require passing tests and approvals
- AR-GAT-07: Failed checks prevent deployment

**Evidence:** Git hook logs, CI pipeline logs, stage transition audit trail, server side validation logs.

**Point tool category:** CI/CD platforms, test frameworks, code quality gates.

### 6. Watch

**Goal:** Trace every prompt, tool call, cost, and decision. Alert on false claim spikes, rule breaks, drift, and cost. Kill switch per agent, team, or all. Compliance reports.

**Required controls:**
- AR-WCH-01: Every agent request is logged (timestamp, agent, model, prompt, response, cost)
- AR-WCH-02: Every tool call decision is logged (tool name, decision, controls, a hash of the input; raw inputs are not stored by default)
- AR-WCH-03: Traces are retained per compliance requirements (minimum 90 days)
- AR-WCH-04: Alerts trigger on false claim rate spikes (threshold defined per agent)
- AR-WCH-05: Alerts trigger on policy violations
- AR-WCH-06: Alerts trigger on cost threshold breaches
- AR-WCH-07: Kill switch stops individual agents, teams, or all agents
- AR-WCH-08: Audit reports are generated for compliance (SOC 2, ISO, GDPR)
- AR-WCH-10: Drift detection compares agent behavior over time

**Evidence:** Trace logs, alert history, kill switch activation logs, compliance reports, drift analysis.

**Point tool category:** Observability platforms, cost tracking, alerting systems.

### 7. Defend

**Goal:** Per-agent identity with short-lived least-privilege credentials. Prompt injection shield. Tool firewall. Data loss guard. Sandboxed code. Signed messages. Continuous red teaming.

**Required controls:**
- AR-DEF-01: Each agent has a unique identity
- AR-DEF-02: Agent credentials are short-lived (maximum 1 hour)
- AR-DEF-03: Agent credentials are scoped to minimum required permissions
- AR-DEF-04: External content is treated as untrusted (prompt injection shield)
- AR-DEF-05: Tool firewall requires human approval for high-risk actions (payments, deletes, sends, deploys)
- AR-DEF-06: Data loss prevention blocks exfiltration of sensitive data
- AR-DEF-07: Code execution is sandboxed
- AR-DEF-08: Agent to agent messages are signed and verified
- AR-DEF-09: Continuous red teaming simulates attacks (monthly minimum)
- AR-DEF-10: Security findings trigger mandatory review and remediation
- AR-DEF-11: Supply chain validation for tools and MCP servers

**Evidence:** Identity logs, credential rotation logs, injection attempt logs, approval logs, sandbox logs, message signatures, red team reports, supply chain manifests.

**Point tool category:** Identity systems, secret management, sandboxes, red teaming tools.

## Maturity model

ArchRig defines five maturity levels. Each level builds on the previous.

### Level 1: Ad hoc

**Entry criteria:**
- Agents are deployed without formal controls
- No centralized policy
- No verification step
- Changes are not versioned
- Logging is inconsistent or absent

**Controls met:** None required.

### Level 2: Guarded

**Entry criteria:**
- Basic guardrails in place (content filters, PII blocking)
- Agents log requests and responses
- Some human oversight for high-risk actions

**Controls met:**
- AR-GOV-05 (banned topics blocked)
- AR-GOV-04 (PII rules enforced)
- AR-WCH-01 (requests logged)
- AR-DEF-05 (high-risk actions require approval)

### Level 3: Governed

**Entry criteria:**
- Central policy registry exists
- All agents follow declared policies
- Changes are versioned in git
- Sources are declared per agent
- Traces are retained for compliance

**Controls met:**
- All Level 2 controls, plus:
- AR-GOV-01, AR-GOV-02, AR-GOV-03, AR-GOV-06, AR-GOV-07 (policy hierarchy and enforcement)
- AR-GND-01, AR-GND-02, AR-GND-04 (source declaration and citation)
- AR-CHG-01, AR-CHG-02 (version control and PR review)
- AR-WCH-02, AR-WCH-03 (tool call logging and retention)
- AR-DEF-01 (agent identity)

### Level 4: Verified

**Entry criteria:**
- Verification step separates claim checking from generation
- Automated evals gate deployments
- Canary deployments are standard
- Kill switch tested and operational
- False claim rate measured and reported
- Server side checks duplicate agent checks

**Controls met:**
- All Level 3 controls, plus:
- AR-VRF-01, AR-VRF-02, AR-VRF-03, AR-VRF-04, AR-VRF-05 (verification and abstention)
- AR-CHG-03, AR-CHG-04, AR-CHG-05, AR-CHG-06 (eval gates, canary, rollback)
- AR-GAT-02, AR-GAT-03, AR-GAT-05, AR-GAT-06, AR-GAT-07 (lifecycle gates and server checks)
- AR-WCH-04, AR-WCH-05, AR-WCH-06, AR-WCH-07 (alerts and kill switch)
- AR-DEF-04, AR-DEF-06, AR-DEF-07 (injection shield, DLP, sandbox)

### Level 5: Proven

**Entry criteria:**
- Continuous red teaming with remediation
- Full traceability for audits (every decision traceable to source)
- Automated drift detection
- Supply chain validation for all tools and servers
- Compliance certified (SOC 2, ISO 42001, or equivalent)
- Rollback capability tested quarterly

**Controls met:**
- All Level 4 controls, plus:
- AR-GND-03, AR-GND-05 (existence checks, source change tracking)
- AR-CHG-07 (rollback testing)
- AR-GAT-01, AR-GAT-04 (full lifecycle adherence)
- AR-WCH-08, AR-WCH-09 (compliance reports, drift detection)
- AR-DEF-02, AR-DEF-03, AR-DEF-08, AR-DEF-09, AR-DEF-10, AR-DEF-11 (short-lived credentials, signing, red teaming, supply chain)

## Integration with point tools

ArchRig is a framework, not a monolith. Each pillar has plug-in points:

- **Ground:** Integrate your vector store, knowledge graph, or document system.
- **Verify:** Plug in your hallucination detector or fact checker.
- **Govern:** Use your existing guardrail or PII detection service.
- **Change:** Connect your eval framework and deployment platform.
- **Gate:** Use your CI/CD system and test framework.
- **Watch:** Forward traces to your observability platform.
- **Defend:** Integrate your identity provider, secret manager, and sandbox.

The ArchRig Gateway coordinates them. You keep your existing investments.

## Deployment models

**ArchRig Core (free, local):**
- CLI tool (`archrig`)
- Policy compiler (archrig.yaml to configs and hooks)
- Local MCP server
- Git hooks

**ArchRig Enterprise (paid):**
- Hosted policy registry
- Central gateway
- Verifier service
- Monitoring dashboard
- Audit ledger
- SSO integration
- Multi-team kill switch

---

**Version:** 0.1  
**Status:** Draft  
**Last updated:** 2026-12-11
