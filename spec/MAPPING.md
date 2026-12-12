# ArchRig Framework Mapping

This document maps ArchRig controls to major AI governance standards and security frameworks:
- NIST AI Risk Management Framework (AI RMF 1.0)
- ISO/IEC 42001:2023 (AI Management System)
- EU AI Act (Regulation (EU) 2024/1689)
- OWASP Top 10 for LLM Applications (v1.1, 2023)
- OWASP Agentic AI Security (emerging work, 2024-2026)

## Mapping conventions

- **Confident:** Direct mapping with high confidence.
- **To confirm:** Mapping is likely but requires legal or technical validation.
- **Partial:** Control addresses part of the requirement.

## NIST AI RMF mapping

The NIST AI RMF organizes activities into four functions: Govern, Map, Measure, Manage.

| ArchRig Control | NIST Function | NIST Category | Notes |
|-----------------|---------------|---------------|-------|
| AR-GOV-01 to AR-GOV-07 | Govern | GOVERN 1.1, 1.2, 1.3 (Policies and oversight) | Confident |
| AR-CHG-06 | Govern | GOVERN 1.5 (AI system lifecycle) | Confident |
| AR-WCH-08 | Govern | GOVERN 1.7 (Accountability structures) | Confident |
| AR-GND-01, AR-GND-02 | Map | MAP 1.1 (Context of use) | Confident |
| AR-VRF-01 to AR-VRF-05 | Measure | MEASURE 2.1, 2.2 (Test and evaluate) | Confident |
| AR-WCH-04, AR-WCH-05, AR-WCH-09 | Measure | MEASURE 2.7 (Performance monitoring) | Confident |
| AR-CHG-03, AR-CHG-04, AR-CHG-05 | Measure | MEASURE 2.3 (Deployment validation) | Confident |
| AR-DEF-04, AR-DEF-06, AR-DEF-09 | Manage | MANAGE 1.1, 1.2 (Risk mitigation) | Confident |
| AR-CHG-07, AR-WCH-07 | Manage | MANAGE 4.1 (Incident response) | Confident |
| AR-DEF-05 | Manage | MANAGE 1.3 (Human oversight) | Confident |
| AR-GAT-01 to AR-GAT-07 | Govern | GOVERN 1.5 (Lifecycle processes) | Confident |
| AR-DEF-11 | Govern | GOVERN 2.2 (Third-party risk) | Confident |

## ISO/IEC 42001:2023 mapping

ISO/IEC 42001 is the management system standard for AI.

| ArchRig Control | ISO Clause | ISO Requirement | Notes |
|-----------------|------------|-----------------|-------|
| AR-GOV-01 to AR-GOV-07 | 5.1, 5.2, 5.3 | Leadership and AI policy | Confident |
| AR-CHG-01, AR-CHG-02, AR-CHG-06 | 6.1 | Risk assessment and treatment | Confident |
| AR-WCH-01, AR-WCH-02, AR-WCH-03 | 7.5 | Documented information | Confident |
| AR-DEF-01, AR-DEF-02, AR-DEF-03 | 7.3 | Competence and resource management | To confirm (applies to agent identity as resource) |
| AR-VRF-01 to AR-VRF-05 | 8.2 | AI system development and deployment | Confident |
| AR-GAT-01 to AR-GAT-07 | 8.3 | AI system lifecycle management | Confident |
| AR-WCH-04 to AR-WCH-09 | 9.1, 9.2 | Monitoring, measurement, analysis, evaluation | Confident |
| AR-CHG-03, AR-CHG-07 | 10.1, 10.2 | Continual improvement | Confident |
| AR-DEF-09, AR-DEF-10 | 6.1.3 | Risk treatment plan | Confident |
| AR-GOV-04, AR-DEF-06 | 8.5 | Data governance | Confident (maps to AI system data handling) |

## EU AI Act mapping

The EU AI Act (Regulation (EU) 2024/1689) imposes obligations on high-risk AI systems.

| ArchRig Control | EU AI Act Obligation | Article | Notes |
|-----------------|---------------------|---------|-------|
| AR-VRF-01 to AR-VRF-05 | Accuracy, robustness, cybersecurity | Article 15 | Confident |
| AR-WCH-01, AR-WCH-02, AR-WCH-03 | Record keeping and logging | Article 12 | Confident |
| AR-DEF-05 | Human oversight | Article 14 | Confident |
| AR-GOV-04, AR-DEF-06 | Data governance | Article 10 | Confident |
| AR-CHG-01, AR-CHG-02, AR-GAT-01 to AR-GAT-07 | Quality management system | Article 17 | Confident |
| AR-WCH-08 | Conformity assessment | Article 43 | To confirm (audit reports support conformity) |
| AR-DEF-04 | Robustness against manipulation | Article 15 | Confident (prompt injection is manipulation) |
| AR-GND-01, AR-GND-02 | Transparency and provision of information | Article 13 | Partial (citations enable transparency) |
| AR-WCH-04, AR-WCH-05, AR-WCH-09 | Post-market monitoring | Article 72 | Confident |
| AR-CHG-05, AR-CHG-07, AR-WCH-07 | Incident response and corrective action | Article 73 | Confident |

## OWASP Top 10 for LLM Applications mapping

OWASP Top 10 for LLM (v1.1) lists common vulnerabilities.

| ArchRig Control | OWASP LLM Vulnerability | Notes |
|-----------------|-------------------------|-------|
| AR-DEF-04 | LLM01: Prompt Injection | Confident (shield treats external content as untrusted) |
| AR-VRF-01 to AR-VRF-05 | LLM02: Insecure Output Handling | Confident (verification checks output before action) |
| AR-DEF-11 | LLM03: Training Data Poisoning | Partial (supply chain validation, but ArchRig does not control model training) |
| AR-DEF-06 | LLM06: Sensitive Information Disclosure | Confident (DLP blocks exfiltration) |
| AR-DEF-01, AR-DEF-02, AR-DEF-03 | LLM08: Excessive Agency | Confident (least privilege and short-lived credentials) |
| AR-DEF-05 | LLM09: Overreliance | Confident (human approval for high-risk actions) |
| AR-GND-03, AR-GND-04 | LLM10: Model Theft (indirect) | To confirm (source control may limit exposure) |
| AR-DEF-07 | LLM04: Model Denial of Service | Partial (sandbox limits resource abuse) |
| AR-DEF-11 | LLM05: Supply Chain Vulnerabilities | Confident (tool and MCP server validation) |

## OWASP Agentic AI Security mapping

OWASP has emerging work on agentic threats. This maps to known threat categories.

| ArchRig Control | Agentic Threat | Notes |
|-----------------|----------------|-------|
| AR-DEF-04 | Direct prompt injection | Confident |
| AR-DEF-04 | Indirect prompt injection (via documents, APIs) | Confident |
| AR-DEF-05 | Tool misuse | Confident (firewall with approval) |
| AR-DEF-01, AR-DEF-02, AR-DEF-03 | Privilege escalation | Confident (identity and least privilege) |
| AR-DEF-06 | Data exfiltration | Confident |
| AR-GND-01, AR-GND-04, AR-VRF-04 | Memory poisoning (source corruption) | To confirm (source control and verification) |
| AR-DEF-08 | Agent impersonation | Confident (signed messages) |
| AR-WCH-06, AR-WCH-07 | Runaway cost | Confident (cost alerts and kill switch) |
| AR-DEF-11 | Supply chain of tools and MCP servers | Confident |
| AR-DEF-09, AR-DEF-10 | Adversarial attacks (via red teaming) | Confident |

## Cross-walk summary

ArchRig provides broad coverage of AI governance standards:

- **NIST AI RMF:** All four functions covered (Govern, Map, Measure, Manage).
- **ISO/IEC 42001:** Core management system requirements met (policy, lifecycle, monitoring, improvement).
- **EU AI Act:** High-risk system obligations addressed (accuracy, logging, human oversight, data governance, quality management).
- **OWASP LLM Top 10:** Most vulnerabilities mitigated (prompt injection, insecure output, sensitive disclosure, excessive agency, supply chain).
- **OWASP Agentic:** Agentic-specific threats covered (injection, tool misuse, privilege escalation, exfiltration, impersonation, cost control).

## Gaps and notes

**Items marked "to confirm":**
- ISO 7.3 (agent identity as resource management) needs legal interpretation.
- EU AI Act Article 43 (audit reports as conformity evidence) needs certification body guidance.
- OWASP LLM10 (model theft) is indirectly addressed; not a primary control goal.
- Agentic memory poisoning needs further threat modeling (ArchRig assumes verified sources).

**Out of scope:**
- Model training security (ArchRig is a deployment framework).
- Physical AI system security (robots, edge devices).
- Fairness and bias (not covered in v0.1; planned for future).

---

**Version:** 0.1  
**Status:** Draft  
**Last updated:** 2026-12-11
