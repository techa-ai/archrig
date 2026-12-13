# ArchRig Control Catalogue

This catalogue lists all ArchRig controls. Each control has an ID, pillar, description, evidence, and minimum maturity level.

## Control table

| ID | Pillar | Control | Evidence | Maturity |
|----|--------|---------|----------|----------|
| AR-GND-01 | Ground | Every agent has a declared source list (documents, APIs, databases, file trees) | Source registry showing declared sources per agent | Level 3 |
| AR-GND-02 | Ground | Agents cite the source for each claim (document name, API endpoint, file path) | Citation logs with source references in agent responses | Level 3 |
| AR-GND-03 | Ground | Agents check that referenced code artifacts exist before recommending them | Pre-action existence check logs in traces | Level 5 |
| AR-GND-04 | Ground | Unapproved sources are blocked at the gateway | Blocked request logs showing rejected source access | Level 3 |
| AR-GND-05 | Ground | Source changes trigger re-evaluation of dependent agents | Source change audit trail linked to agent re-eval records | Level 5 |
| AR-VRF-01 | Verify | Every action has a verification step (automated check or human approval) | Verification logs showing check result per action | Level 4 |
| AR-VRF-02 | Verify | Verifier is separate from the agent (different model or rule engine) | Architecture diagram and code showing verifier independence | Level 4 |
| AR-VRF-03 | Verify | Agents abstain with "cannot verify" rather than guessing | Abstention logs showing agent refusal when unverifiable | Level 4 |
| AR-VRF-04 | Verify | Verification failures are logged with the original claim and source | Failure logs containing claim, source, and reason | Level 4 |
| AR-VRF-05 | Verify | False claim rate is measured per agent and per source | False claim rate reports with breakdown by agent and source | Level 4 |
| AR-GOV-01 | Govern | Policy hierarchy (organization, department, team, agent) | Policy registry showing layer structure | Level 3 |
| AR-GOV-02 | Govern | Child policies can only add restrictions, not remove them | Policy validation logs showing inheritance enforcement | Level 3 |
| AR-GOV-03 | Govern | Allowed tools, data sources, and spend limits are declared per layer | Policy documents with tool, data, and budget declarations | Level 3 |
| AR-GOV-04 | Govern | PII handling rules (redact, mask, block) are enforced at the gateway | PII detection logs and redaction/block records | Level 2 |
| AR-GOV-05 | Govern | Banned topics and sensitive domains are blocked | Blocked content logs with topic/domain match reason | Level 2 |
| AR-GOV-06 | Govern | Policy changes are versioned and require approval | Policy change history with approver and timestamp | Level 3 |
| AR-GOV-07 | Govern | Every agent request is matched against the full policy stack | Request evaluation logs showing policy stack traversal | Level 3 |
| AR-CHG-01 | Change | Every change (prompt, model, tool, rule, source) is in version control | Git commit history for all configuration files | Level 3 |
| AR-CHG-02 | Change | Changes require pull request review before merge | Pull request logs with reviewer approval | Level 3 |
| AR-CHG-03 | Change | Automated evals gate deployment (accuracy, safety, performance) | Eval results with pass/fail gates per deployment | Level 4 |
| AR-CHG-04 | Change | Canary deployment to 5% traffic before full rollout | Canary deployment logs showing traffic split | Level 4 |
| AR-CHG-05 | Change | Automatic rollback when error rate or false claim rate exceeds threshold | Rollback logs triggered by threshold breach | Level 4 |
| AR-CHG-06 | Change | Model version changes are treated as code changes (eval and canary required) | Model version change records with eval and canary evidence | Level 4 |
| AR-CHG-07 | Change | Rollback capability is tested quarterly | Rollback test reports with quarterly cadence | Level 5 |
| AR-GAT-01 | Gate | Agents follow staged lifecycle (spec, plan, build, test, review, release) | Stage transition logs per agent change | Level 5 |
| AR-GAT-02 | Gate | Pre-commit hooks validate before code enters version control | Git hook execution logs with validation results | Level 4 |
| AR-GAT-03 | Gate | CI runs full test suite on every commit | CI pipeline logs showing test execution per commit | Level 4 |
| AR-GAT-04 | Gate | Agents cannot bypass lifecycle stages | Access control logs showing stage enforcement | Level 5 |
| AR-GAT-05 | Gate | Server side checks duplicate agent side checks | Server validation logs matching agent checks | Level 4 |
| AR-GAT-06 | Gate | Release gates require passing tests and approvals | Release logs with test results and approvals | Level 4 |
| AR-GAT-07 | Gate | Failed checks prevent deployment | Deployment rejection logs from failed checks | Level 4 |
| AR-WCH-01 | Watch | Every agent request is logged (timestamp, agent, model, prompt, response, cost) | Request trace logs with all required fields | Level 2 |
| AR-WCH-02 | Watch | Every tool call decision is logged (tool name, decision, controls, a hash of the input; raw inputs are not stored by default) | Tool call trace logs with all required fields | Level 3 |
| AR-WCH-03 | Watch | Traces are retained per compliance requirements (minimum 90 days) | Trace retention policy and storage proof | Level 3 |
| AR-WCH-04 | Watch | Alerts trigger on false claim rate spikes (threshold defined per agent) | Alert history showing false claim triggers | Level 4 |
| AR-WCH-05 | Watch | Alerts trigger on policy violations | Alert history showing policy violation triggers | Level 4 |
| AR-WCH-06 | Watch | Alerts trigger on cost threshold breaches | Alert history showing cost threshold triggers | Level 4 |
| AR-WCH-07 | Watch | Kill switch stops individual agents, teams, or all agents | Kill switch activation logs with scope | Level 4 |
| AR-WCH-08 | Watch | Audit reports are generated for compliance (SOC 2, ISO, GDPR) | Sample audit reports with compliance mapping | Level 5 |
| AR-WCH-09 | Watch | New threats are learned from public feeds on a schedule and acted on: malware installs blocked, exploited software, email spoofing gaps and lookalike domains reported | watch_run and watch_finding ledger events; .archrig/watch/blocklist.json | Level 3 |
| AR-WCH-10 | Watch | Drift detection compares agent behavior over time | Drift analysis reports with baseline comparison | Level 5 |
| AR-DEF-01 | Defend | Each agent has a unique identity | Agent identity registry | Level 3 |
| AR-DEF-02 | Defend | Agent credentials are short-lived (maximum 1 hour) | Credential issuance logs with expiry timestamps | Level 5 |
| AR-DEF-03 | Defend | Agent credentials are scoped to minimum required permissions | Permission grants showing least privilege principle | Level 5 |
| AR-DEF-04 | Defend | External content is treated as untrusted (prompt injection shield) | Injection attempt logs with blocked attacks | Level 4 |
| AR-DEF-05 | Defend | Tool firewall requires human approval for high-risk actions (payments, deletes, sends, deploys) | Approval logs for high-risk tool calls | Level 2 |
| AR-DEF-06 | Defend | Data loss prevention blocks exfiltration of sensitive data | DLP logs showing blocked exfiltration attempts | Level 4 |
| AR-DEF-07 | Defend | Code execution is sandboxed | Sandbox configuration and execution logs | Level 4 |
| AR-DEF-08 | Defend | Agent to agent messages are signed and verified | Message signature logs with verification results | Level 5 |
| AR-DEF-09 | Defend | Continuous red teaming simulates attacks (monthly minimum) | Red team reports with monthly cadence | Level 5 |
| AR-DEF-10 | Defend | Security findings trigger mandatory review and remediation | Security finding logs with remediation status | Level 5 |
| AR-DEF-11 | Defend | Supply chain validation for tools and MCP servers | Supply chain manifest with validation records | Level 5 |

## Control count by pillar

- Ground: 5 controls
- Verify: 5 controls
- Govern: 7 controls
- Change: 7 controls
- Gate: 7 controls
- Watch: 10 controls
- Defend: 11 controls

**Total: 52 controls**

## Control count by maturity level

- Level 2: 4 controls
- Level 3: 14 controls
- Level 4: 20 controls
- Level 5: 14 controls

**Total: 52 controls**

## Usage notes

**For implementers:**
- Start with Level 2 controls (minimum viable governance).
- Progress to Level 3 (centralized policy and versioning).
- Level 4 adds verification and gates (production ready).
- Level 5 is continuous assurance (audit and certification ready).

**For auditors:**
- Request evidence listed in the Evidence column.
- Check that lower level controls remain in place as the organization advances.
- Verify that controls are enforced by the system, not just documented.

---

**Version:** 0.1  
**Status:** Draft  
**Last updated:** 2026-12-11
