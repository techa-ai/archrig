// OWNER: worker F.

import { kill } from '../../control/killswitch.js';
import { flag } from '../util.js';

export async function run(args: string[]): Promise<void> {
  const root = process.cwd();

  const agent = flag(args, 'agent');
  const reason = flag(args, 'reason');
  const by = flag(args, 'by');

  if (!reason) {
    console.error('Usage: archrig kill [--agent <id>] --reason <text> [--by <name>]');
    process.exit(1);
  }

  const state = kill(root, {
    agent,
    reason,
    by: by || 'unknown'
  });

  console.log(`Kill switch activated: ${state.scope}`);
  console.log(`Reason: ${state.reason}`);
  console.log(`By: ${state.by}`);
  console.log(`At: ${state.at}`);
}
