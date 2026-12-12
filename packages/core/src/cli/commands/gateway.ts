import { findRepoRoot, findConfig } from '../util.js';
import { join } from 'path';
import { loadConfig } from '../../policy/loader.js';
import { mergeLayers } from '../../policy/merger.js';
import { startGateway } from '../../gateway/server.js';

export async function run(args: string[]): Promise<void> {
  const root = findRepoRoot(process.cwd());
  const config = loadConfig(join(root, findConfig(root)), root);
  const merged = mergeLayers(config);
  // Fail closed: never start with an incomplete policy.
  if (merged._mergeErrors?.length) {
    console.error(`Policy incomplete: ${merged._mergeErrors.join('; ')}`);
    process.exit(1);
  }

  // Parse args
  let port: number | undefined;
  let host: string | undefined;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--port' && args[i + 1]) {
      port = parseInt(args[i + 1], 10);
      i++;
    } else if (args[i] === '--host' && args[i + 1]) {
      host = args[i + 1];
      i++;
    }
  }

  const handle = await startGateway({ root, config: merged, port, host });

  console.log(`ArchRig gateway listening on ${host || '127.0.0.1'}:${handle.port}`);
  console.log('Routes:');
  console.log('  POST /openai/v1/chat/completions');
  console.log('  POST /anthropic/v1/messages');
  console.log('  GET /healthz');
  console.log('  GET /status');
  console.log('');
  console.log('Press Ctrl+C to stop');

  // Keep process alive
  process.on('SIGINT', async () => {
    console.log('\nShutting down...');
    await handle.close();
    process.exit(0);
  });

  process.on('SIGTERM', async () => {
    await handle.close();
    process.exit(0);
  });

  // Keep process alive
  await new Promise(() => {});
}
