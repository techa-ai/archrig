# ArchRig Watch

Watch is a screener. It learns about new threats from public feeds, scans the places attackers aim at, and acts on what it finds. It is useful to every company, including companies that run no AI agents yet.

```bash
npx archrig watch                    # one run
npx archrig watch --every 6h         # keep running
npx archrig watch --domain example.com.au --json
```

## What it learns

| Feed | What it gives |
| --- | --- |
| CISA Known Exploited Vulnerabilities | Flaws attackers are exploiting now, including those used in ransomware |
| OSV.dev | Published vulnerabilities and malware entries (MAL) for npm and PyPI packages |

No account or key is needed. Watch sends OSV the names and versions of your dependencies and nothing else. DNS lookups go to your normal resolver. There is no telemetry.

## What it scans

- **Dependencies:** every `package-lock.json`, pinned `requirements*.txt`, `gradle.lockfile` and `go.sum` in the repository.
- **SBOMs, including container images:** any CycloneDX or SPDX JSON file (`*.cdx.json`, `*.spdx.json`, `bom.json`, `sbom.json`, or `--sbom <file>`). This covers Java libraries (Maven), Go, .NET, Ruby, Rust and PHP packages, and the operating system packages of Debian, Ubuntu, Alpine, Wolfi and Chainguard base images. Red Hat RPMs are counted but not checked yet. Severity comes from the advisory or its CVSS score, and any flaw on the CISA exploited list is raised to critical.
- **AI tool settings:** `.mcp.json`, `.cursor/mcp.json`, `.vscode/settings.json`, `.vscode/mcp.json`, `.claude/settings.json`, `.gemini/settings.json` and others, for keys kept in plain text.
- **Software you run:** the products you list, matched against the exploited list.
- **Your email domains:** SPF and DMARC, so attackers cannot send email as you.
- **Lookalike domains:** likely typos of your domain (dropped, doubled and swapped letters, lookalike letters, other endings), checked for registration and mail servers.

## What it does

| Finding | Action |
| --- | --- |
| A dependency is listed as malware | Added to `.archrig/watch/blocklist.json`. From then on the firewall blocks installs of that version through the Claude Code hook, the MCP proxy and any tool call ArchRig checks. An unpinned install of a package with bad versions goes to a person. |
| A dependency has a published vulnerability | Reported with severity and the fix |
| Software you run is being exploited | Reported as critical with CISA's required action |
| A key sits in plain text in an AI tool settings file | Reported; the value is never printed or logged |
| SPF or DMARC is missing or not enforced | Reported with the record to publish |
| A lookalike domain is registered | Written to `.archrig/watch/lookalike-domains.txt` for your email filter |
| A feed cannot be read | Reported, and the run fails, so CI never passes an incomplete scan |
| A lockfile or SBOM cannot be parsed | Reported, and the run fails |

Every finding is written to the signed ledger as `watch_finding`, and every run as `watch_run`, so they reach your SIEM through `archrig siem forward`. The exit code is 2 for a critical finding and 1 for a high one, so a scheduled CI job fails when it matters.

Watch only adds blocks. Nothing it learns can loosen a policy.

## In GitLab CI

Findings appear in merge requests, and on GitLab Ultimate in the Security Dashboard. The code never leaves your GitLab.

```yaml
archrig_watch:
  stage: test
  image: node:22
  script:
    - trivy image --quiet --format cyclonedx -o image.cdx.json "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA"
    - mvn -q org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom   # Java services: target/bom.json
    - npx archrig watch --gitlab-report
  artifacts:
    when: always
    reports:
      dependency_scanning: gl-dependency-scanning-report.json
      container_scanning: gl-container-scanning-report.json
```

The job fails on a critical finding (exit code 2). Add `allow_failure: { exit_codes: [1] }` to let high findings through while critical ones stop the pipeline.

## Configure

```yaml
watch:
  screener:
    domains: [example.com.au]
    software:
      - { vendor: Microsoft, product: Exchange Server }
      - { vendor: Fortinet, product: FortiOS }
    sboms: [build/image.cdx.json]
    checks: { lookalikes: true, email: true, packages: true, agent_configs: true, exploited: true }
    block_malicious: true
```

## What it does not do

Watch does not stop a deepfake call or absorb a denial of service attack, and it does not patch your servers. It tells you, early and with evidence, where those attacks are most likely to land, and it closes the doors it can close on its own.
