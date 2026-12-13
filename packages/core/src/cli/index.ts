#!/usr/bin/env node
// Command registry. Each command lives in ./commands/<name>.ts and exports run(args).

const COMMANDS: Record<string, { load: () => Promise<{ run: (args: string[]) => Promise<void> }>; help: string }> = {
  build: { load: () => import('./commands/build.js'), help: 'build [config] [output]   Compile archrig.yaml for every AI' },
  check: { load: () => import('./commands/check.js'), help: 'check [--stage=<name>]    Check staged files and run gate checks' },
  ledger: { load: () => import('./commands/ledger.js'), help: 'ledger verify|anchor      Verify or anchor the audit ledger' },
  mcp: { load: () => import('./commands/mcp.js'), help: 'mcp                       Start the ArchRig MCP server on stdio' },
  'mcp-proxy': { load: () => import('./commands/mcp-proxy.js'), help: 'mcp-proxy -- <cmd...>     Enforce policy in front of another MCP server' },
  gateway: { load: () => import('./commands/gateway.js'), help: 'gateway [--port 8787]     Run the policy gateway for model APIs' },
  hook: { load: () => import('./commands/hook.js'), help: 'hook claude               Claude Code PreToolUse hook (reads stdin)' },
  managed: { load: () => import('./commands/managed.js'), help: 'managed claude|verify     Generate or verify managed settings' },
  agents: { load: () => import('./commands/agents.js'), help: 'agents list|verify        AI agent register: owners, purpose, permissions' },
  identity: { load: () => import('./commands/identity.js'), help: 'identity issue|verify     Short-lived agent tokens' },
  keys: { load: () => import('./commands/keys.js'), help: 'keys generate             Create signing keys in .archrig/keys' },
  a2a: { load: () => import('./commands/a2a.js'), help: 'a2a sign|verify           Sign and verify agent to agent messages' },
  approvals: { load: () => import('./commands/approvals.js'), help: 'approvals list|approve|deny  Human approval queue' },
  kill: { load: () => import('./commands/kill.js'), help: 'kill [--agent <id>]       Stop all agents or one agent' },
  resume: { load: () => import('./commands/resume.js'), help: 'resume [--agent <id>]     Resume after a kill' },
  stats: { load: () => import('./commands/stats.js'), help: 'stats                     Verified rate, blocks and decisions from the ledger' },
  dashboard: { load: () => import('./commands/dashboard.js'), help: 'dashboard [--port 8790]   Web dashboard: approvals, kill switch, events' },
  registry: { load: () => import('./commands/registry.js'), help: 'registry serve|publish|pull|status  Signed org and team policy registry' },
  login: { load: () => import('./commands/login.js'), help: 'login [status|logout]     Sign in with your company SSO (device flow)' },
  redteam: { load: () => import('./commands/redteam.js'), help: 'redteam [--json] [--out f] Attack your own policy and report what got through' },
  bench: { load: () => import('./commands/bench.js'), help: 'bench [--detectors a,b] [--out f]  Detection benchmark on public datasets' },
  server: { load: () => import('./commands/server.js'), help: 'server --data <dir>       Hosted control plane: registry, ledger, dashboard, SSO' },
  watch: { load: () => import('./commands/watch.js'), help: 'watch [--every 6h] [--domain d]  Screen for new threats: malware, exploited flaws, spoofing, lookalike domains' },
  siem: { load: () => import('./commands/siem.js'), help: 'siem export|forward       Export ledger to OCSF/CEF or forward to SIEM' },
};

async function main() {
  const [command, ...args] = process.argv.slice(2);
  const entry = command ? COMMANDS[command] : undefined;
  if (!entry) {
    console.log('ArchRig v0.5.0, open framework for governing AI agents\n\nUsage:\n' +
      Object.values(COMMANDS).map((c) => '  archrig ' + c.help).join('\n') + '\n\nDocs: https://archrig.com/docs');
    if (command && command !== 'help' && command !== '--help') process.exit(1);
    return;
  }
  // --help never runs the command; it prints the usage line and the docs link.
  if (args.includes('--help') || args.includes('-h')) {
    console.log('Usage: archrig ' + entry.help + '\n\nDocs: https://archrig.com/docs');
    return;
  }
  try {
    const mod = await entry.load();
    await mod.run(args);
  } catch (error) {
    console.error('Error:', error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}

main();
