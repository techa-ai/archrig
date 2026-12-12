// OWNER: lead
import { startMCPServer } from '../../mcp/server.js';
import { findConfig } from '../util.js';

export async function run(args: string[]): Promise<void> {
  const configPath = findConfig();
  console.error('Starting ArchRig MCP server...');
  await startMCPServer(configPath);

}
