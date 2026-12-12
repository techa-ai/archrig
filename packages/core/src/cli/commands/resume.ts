// OWNER: worker F.

import { resume } from '../../control/killswitch.js';
import { flag } from '../util.js';

export async function run(args: string[]): Promise<void> {
  const root = process.cwd();

  const agent = flag(args, 'agent');
  const by = flag(args, 'by');

  resume(root, {
    agent,
    by: by || 'unknown'
  });

  console.log(`Kill switch lifted: ${agent || 'all'}`);
  console.log(`By: ${by || 'unknown'}`);
}
