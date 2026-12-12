# ArchRig Core

Enterprise framework for agentic deployments. Define your rules once; every agent on every AI follows.

## Installation

```bash
npm install archrig
```

## Quick Start

Create an `archrig.yaml` file:

```yaml
org:
  name: "Your Company"

tools:
  allow:
    - "read_file"
    - "write_file"
  deny:
    - "delete_database"

paths:
  forbidden:
    - ".env"
    - "secrets/*"

approvals:
  actions:
    - payment
    - delete
    - deploy

gates:
  build:
    checks:
      - name: "lint"
        command: "npm run lint"
        required: true
```

Build instruction files:

```bash
archrig build
```

This generates:
- `CLAUDE.md` (Claude instructions)
- `AGENTS.md` (agent instructions)
- `GEMINI.md` (Gemini instructions)
- `.github/copilot-instructions.md` (GitHub Copilot)
- `.cursor/rules/archrig.mdc` (Cursor)
- `openapi.archrig.json` (OpenAPI tool spec)
- Git hooks (pre-commit, pre-push)

## Commands

### Build

Compile archrig.yaml to instruction files:

```bash
archrig build [config] [output]
```

### Check

Check staged files against policy:

```bash
archrig check
archrig check --stage=build
```

### Ledger

Verify audit ledger integrity:

```bash
archrig ledger verify
```

### MCP Server

Start MCP server for Claude integration:

```bash
archrig mcp
```

Add to your Claude MCP config:

```json
{
  "mcpServers": {
    "archrig": {
      "command": "archrig",
      "args": ["mcp"]
    }
  }
}
```

## Layer Merge

ArchRig supports layered policies with tighten-only semantics:

```yaml
layers:
  org:
    tools:
      deny:
        - "dangerous_tool"
  department:
    paths:
      forbidden:
        - "config/production/*"
  agent:
    approvals:
      actions:
        - send
```

Lower layers can only add restrictions, never loosen them.

## MCP Tools

The MCP server provides these tools:

- `policy_get` - Get current policy configuration
- `policy_check` - Check files or diff against policy
- `gate_status` - Get status of gate checks
- `run_checks` - Run gate checks for a stage
- `verify_claims` - Verify claims against the repository
- `package_facts` - Get installed package versions

## Audit Ledger

ArchRig maintains an append-only, hash-chained audit ledger at `.archrig/ledger.jsonl`. Every action is logged and verifiable.

## License

UNLICENSED (private)
