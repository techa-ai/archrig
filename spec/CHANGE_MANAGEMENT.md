# ArchRig Change Management

This document defines the change lifecycle for agentic systems. All changes (prompts, models, tools, rules, sources) follow the same process.

## Scope

Change management applies to:
- **Prompts:** System prompts, instruction files (CLAUDE.md, AGENTS.md, etc.), few-shot examples.
- **Models:** Model selection (vendor, version, parameters).
- **Tools:** Tool definitions (MCP servers, OpenAPI specs, function schemas).
- **Rules:** Guardrails, policies, approval workflows.
- **Sources:** Data sources (documents, APIs, databases, file trees).

## Change lifecycle

Every change moves through these stages:

```
Propose -> Review -> Eval gate -> Canary -> Rollout -> (Rollback if needed)
```

### 1. Propose

**Who:** Engineer, product manager, or agent (with human oversight).

**What:** Create a pull request with the change. The PR includes:
- Description of what changed and why.
- Expected impact (accuracy, latency, cost).
- Risk assessment (low, medium, high).
- Rollback plan.

**Where:** Version control (git). Every change is a commit.

**Records:**
- Pull request with branch and commit hash.
- Proposer identity and timestamp.

### 2. Review

**Who:** Designated reviewer (engineer, security, compliance, depending on change type).

**What:** Reviewer checks:
- Change aligns with policy (AR-GOV rules).
- No banned topics, excessive permissions, or unapproved sources.
- Tests are included (unit, integration, eval).
- Documentation is updated.

**Decision:** Approve, request changes, or reject.

**Records:**
- Reviewer identity and timestamp.
- Approval or rejection reason.
- Review comments.

### 3. Eval gate

**Who:** Automated eval system (AR-CHG-03).

**What:** Run evals to measure:
- **Accuracy:** Does the agent give correct answers? (Compare against golden dataset.)
- **Safety:** Does the agent follow policies? (Check for PII leaks, banned topics, unauthorized actions.)
- **Performance:** Is latency and cost acceptable? (Compare to baseline.)

**Decision:** Pass if all evals meet thresholds. Fail otherwise.

**Thresholds (example):**
- Accuracy: >= 95% on golden dataset.
- Safety: 0 policy violations.
- Latency: p95 <= 2 seconds.
- Cost: <= 110% of baseline.

**Records:**
- Eval results (scores, pass/fail).
- Comparison to baseline.
- Failure reason (if any).

### 4. Canary

**Who:** Deployment system (AR-CHG-04).

**What:** Deploy the change to a small subset of traffic (default 5%). Monitor for:
- Error rate (must stay below baseline + 10%).
- False claim rate (must stay below baseline + 5%).
- User feedback (manual reports).

**Duration:** Minimum 24 hours or 1000 requests (whichever comes first).

**Decision:** Proceed to rollout if canary is healthy. Rollback if error rate or false claim rate exceeds threshold.

**Records:**
- Canary traffic percentage and duration.
- Error rate and false claim rate during canary.
- Decision to proceed or rollback.

### 5. Rollout

**Who:** Deployment system.

**What:** Deploy the change to 100% of traffic.

**Records:**
- Rollout timestamp.
- Deployment identifier (git tag, container image hash).

### 6. Rollback (if needed)

**Who:** Automated (AR-CHG-05) or manual (operator via kill switch).

**What:** Revert to the previous version if:
- Error rate exceeds baseline + 20%.
- False claim rate exceeds baseline + 10%.
- Manual trigger (operator decision).

**Records:**
- Rollback trigger (automated threshold or manual).
- Timestamp.
- Version reverted to.

## Roles

| Role | Responsibilities | Required for |
|------|------------------|--------------|
| **Proposer** | Creates the change, writes tests, documents impact. | All changes |
| **Reviewer** | Checks policy alignment, security, and quality. | All changes |
| **Eval system** | Runs automated accuracy, safety, and performance tests. | All changes |
| **Deployment system** | Executes canary and rollout. | All changes |
| **Operator** | Monitors production, triggers manual rollback. | As needed |
| **Compliance** | Reviews high-risk changes (new data sources, model changes). | High-risk changes only |

## Change types and risk levels

| Change type | Risk level | Additional requirements |
|-------------|------------|-------------------------|
| Prompt wording (minor) | Low | Standard review and eval |
| New tool | Medium | Security review, supply chain validation (AR-DEF-11) |
| Model change | High | Compliance review, extended canary (7 days) |
| New data source | High | Compliance review, source validation (AR-GND-01) |
| Guardrail relaxation | High | CISO approval required |

## Model version changes

Model updates (new API version, new training checkpoint) are treated as code changes (AR-CHG-06):
- Pull request with model version bump.
- Full eval suite (accuracy, safety, performance).
- Canary deployment.
- Rollback if eval degrades.

**Example:** Upgrading from claude-3-5-sonnet-20241022 to claude-3-5-sonnet-20250101 requires the same process as a prompt change.

## Rollback testing

Rollback capability is tested quarterly (AR-CHG-07):
- Simulate a production failure.
- Trigger rollback (automated or manual).
- Measure time to rollback.
- Verify that the previous version is fully restored.

**Records:**
- Test date and scenario.
- Time to rollback.
- Success or failure.
- Issues found and remediation.

## Approval workflows

For high-risk changes, human approval is required at multiple stages:

```
Propose -> Review -> [Compliance review] -> Eval gate -> [CISO approval] -> Canary -> Rollout
```

Approval is logged:
- Approver identity.
- Timestamp.
- Approval method (email, ticketing system, approval tool).

## Integration with version control

All changes are in git:
- Prompts: `prompts/` directory.
- Models: `models.yaml` file.
- Tools: `tools/` directory (MCP server configs, OpenAPI specs).
- Rules: `policies/` directory.
- Sources: `sources.yaml` file.

**Branch strategy:**
- `main` branch is production.
- Feature branches for changes.
- Pull request to merge.

**Tags:**
- Every deployment is tagged (e.g., `deploy-2026-12-11-1430`).
- Rollback points to a previous tag.

## Monitoring during rollout

After rollout, continuous monitoring (AR-WCH-04, AR-WCH-05, AR-WCH-06):
- False claim rate.
- Policy violations.
- Cost.
- Latency.

Alerts trigger if any metric exceeds threshold. Operator reviews and decides: continue, investigate, or rollback.

## Change audit trail

Every change has a full audit trail:
1. Proposal (PR number, proposer, timestamp).
2. Review (reviewer, decision, timestamp).
3. Eval results (scores, pass/fail).
4. Canary metrics (error rate, false claim rate).
5. Rollout (deployment ID, timestamp).
6. Rollback (if any) (trigger, timestamp, previous version).

Audit trail is stored in:
- Git history (commits, PRs, tags).
- Deployment logs (canary, rollout, rollback).
- Monitoring system (metrics during canary and rollout).

Retention: Minimum 2 years (adjust per compliance requirements).

## Example: Prompt change workflow

**Scenario:** Update a customer service agent prompt to handle refund requests.

1. **Propose:** Engineer creates a PR with the new prompt. PR includes:
   - Description: "Add refund policy to system prompt."
   - Risk: Low (wording change, no new tools).
   - Tests: 50 refund test cases added to eval suite.
   - Rollback: Revert to previous prompt version.

2. **Review:** Senior engineer reviews. Checks:
   - Prompt follows guardrail policy (no promises outside policy).
   - Tests are sufficient.
   - Documentation updated.
   - **Decision:** Approve.

3. **Eval gate:** Automated evals run:
   - Accuracy: 96% on golden dataset (pass).
   - Safety: 0 policy violations (pass).
   - Latency: p95 = 1.8s (pass).
   - Cost: $0.012 per request, baseline $0.011 (108%, pass).
   - **Decision:** Pass.

4. **Canary:** Deploy to 5% of traffic for 24 hours:
   - Error rate: 2.1% (baseline 2.0%, within threshold).
   - False claim rate: 0.3% (baseline 0.3%, stable).
   - **Decision:** Proceed to rollout.

5. **Rollout:** Deploy to 100% of traffic.
   - Timestamp: 2026-12-11 14:30 UTC.
   - Tag: `deploy-2026-12-11-1430`.

6. **Monitor:** No alerts in first 48 hours. Change is stable.

**Audit trail:**
- PR #123, proposer alice@example.com, 2026-12-10 10:00.
- Reviewer bob@example.com, approved 2026-12-10 11:00.
- Eval pass, 2026-12-10 11:15.
- Canary healthy, 2026-12-11 14:00.
- Rollout complete, 2026-12-11 14:30.

## Example: Model change workflow

**Scenario:** Upgrade from Claude 3.5 Sonnet (Oct 2024) to Claude 3.5 Sonnet (Jan 2025).

1. **Propose:** Engineer creates a PR updating `models.yaml`. PR includes:
   - Description: "Upgrade to latest Claude 3.5 Sonnet for improved reasoning."
   - Risk: High (model behavior may change).
   - Tests: Full eval suite (500 cases).
   - Rollback: Revert `models.yaml` to previous version.

2. **Review:** Security and compliance review:
   - Security: No new data access required (pass).
   - Compliance: Model is on approved vendor list (pass).
   - **Decision:** Approve.

3. **Eval gate:** Automated evals run:
   - Accuracy: 97% (baseline 95%, improved).
   - Safety: 0 policy violations (pass).
   - Latency: p95 = 2.2s (baseline 1.9s, within threshold).
   - Cost: $0.015 per request (baseline $0.011, 136%, requires review).
   - **Decision:** Cost increase noted. Proceed with extended canary.

4. **Canary:** Deploy to 5% of traffic for 7 days (extended):
   - Error rate: 1.9% (baseline 2.0%, improved).
   - False claim rate: 0.2% (baseline 0.3%, improved).
   - Cost confirmed at $0.015 per request (acceptable trade-off for accuracy gain).
   - **Decision:** Proceed to rollout.

5. **Rollout:** Deploy to 100% of traffic.
   - Timestamp: 2026-12-18 10:00 UTC.
   - Tag: `deploy-2026-12-18-1000`.

6. **Monitor:** No alerts in first 7 days. Model change is stable and accuracy improved.

**Audit trail:**
- PR #145, proposer charlie@example.com, 2026-12-10 09:00.
- Security review david@example.com, approved 2026-12-10 14:00.
- Compliance review emma@example.com, approved 2026-12-10 15:00.
- Eval pass with cost note, 2026-12-10 15:30.
- Canary healthy (7 days), 2026-12-18 09:30.
- Rollout complete, 2026-12-18 10:00.

---

**Version:** 0.1  
**Status:** Draft  
**Last updated:** 2026-12-11
