import { resolveCaller } from '../../identity/resolve.js';
// archrig mcp-proxy: runtime gateway for MCP clients.

import { createProxy } from '../../mcpproxy/index.js';
import { loadConfig } from '../../policy/loader.js';
import { findConfig } from '../util.js';
import { mergeLayers } from '../../policy/merger.js';
import { join } from 'path';
import { existsSync } from 'fs';

export async function run(args: string[]): Promise<void> {
  let name: string | undefined;
  let agent: string | undefined;
  let pin = false;
  const command: string[] = [];

  // Parse args: --name <server> [--agent <id>] [--pin] -- <command> [args...]
  let i = 0;
  let seenDoubleDash = false;

  while (i < args.length) {
    if (args[i] === '--') {
      seenDoubleDash = true;
      i++;
      break;
    }

    if (args[i] === '--name') {
      name = args[i + 1];
      i += 2;
      continue;
    }

    if (args[i] === '--agent') {
      agent = args[i + 1];
      i += 2;
      continue;
    }

    if (args[i] === '--pin') {
      pin = true;
      i++;
      continue;
    }

    throw new Error(`Unknown option: ${args[i]}`);
  }

  if (!name) {
    throw new Error('Missing required option: --name');
  }

  if (!seenDoubleDash) {
    throw new Error('Missing -- separator before downstream command');
  }

  // Collect downstream command
  while (i < args.length) {
    command.push(args[i]);
    i++;
  }

  if (command.length === 0) {
    throw new Error('Missing downstream MCP server command');
  }

  // Agent from --agent, env, or 'unknown'
  const resolvedAgent = agent ?? process.env.ARCHRIG_AGENT ?? 'unknown';

  // Find repo root
  const root = findRepoRoot(process.cwd());
  if (!root) {
    throw new Error('Not inside an ArchRig repo (no .archrig/ found)');
  }

  // Load config
  const configPath = join(root, findConfig(root));
  if (!existsSync(configPath)) {
    throw new Error(`No archrig.yaml found in ${root}`);
  }
  const baseConfig = loadConfig(configPath, root);

  // An agent token, when given, names the agent and its task scope. A bad token stops the proxy.
  const caller = resolveCaller(root, resolvedAgent);
  if (caller.error) throw new Error(caller.error);
  const config = mergeLayers(baseConfig);
  // Fail closed: never proxy with an incomplete policy.
  if (config._mergeErrors?.length) {
    console.error(`[archrig] Policy incomplete: ${config._mergeErrors.join('; ')}`);
    process.exit(1);
  }

  // Run proxy
  await createProxy({
    name,
    command,
    agent: caller.agent,
    task: caller.task,
    root,
    config,
    pin
  });
}

function findRepoRoot(start: string): string | undefined {
  let current = start;
  while (current !== '/') {
    if (existsSync(join(current, '.archrig'))) {
      return current;
    }
    current = join(current, '..');
  }
  return undefined;
}
