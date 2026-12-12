import { createServer, IncomingMessage } from 'http';
import { randomBytes } from 'crypto';
import { findRepoRoot, findConfig, flag } from '../util.js';
import { join } from 'path';
import { loadConfig } from '../../policy/loader.js';
import { createDashboardHandler } from '../../dashboard/index.js';
import type { Principal } from '../../runtime/contracts.js';

export async function run(args: string[]): Promise<void> {
  const root = findRepoRoot(process.cwd());
  const config = loadConfig(join(root, findConfig(root)));

  // Parse port from args or config
  const portArg = flag(args, 'port');
  const port = portArg ? parseInt(portArg, 10) : (config.dashboard?.port || 8790);

  // Generate a random token for local auth
  const localToken = randomBytes(32).toString('hex');

  // Local authenticate function: accepts the generated token only
  const authenticate = async (req: IncomingMessage): Promise<Principal | null> => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return null;
    }

    const token = authHeader.slice(7);
    if (token !== localToken) {
      return null;
    }

    return {
      subject: process.env.USER || 'local',
      roles: ['admin', 'approver', 'viewer'],
      via: 'local'
    };
  };

  const handler = createDashboardHandler({ root, authenticate });

  const server = createServer(async (req, res) => {
    try {
      const handled = await handler(req, res);
      if (!handled) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Not found' }));
      }
    } catch (error) {
      console.error('Request error:', error);
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Internal server error' }));
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.listen(port, '127.0.0.1', () => resolve());
    server.on('error', reject);
  });

  const url = `http://127.0.0.1:${port}/dashboard#token=${localToken}`;
  console.log(`Dashboard: ${url}`);
  console.log('Press Ctrl+C to stop');

  // Handle shutdown
  process.on('SIGINT', () => {
    console.log('\nShutting down...');
    server.close(() => process.exit(0));
  });

  process.on('SIGTERM', () => {
    server.close(() => process.exit(0));
  });

  // Keep process alive
  await new Promise(() => {});
}
