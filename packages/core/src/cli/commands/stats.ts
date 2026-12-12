// OWNER: worker F.

import { computeStats } from '../../stats/index.js';
import { flag } from '../util.js';

export async function run(args: string[]): Promise<void> {
  const root = process.cwd();

  const json = args.includes('--json');
  const agent = flag(args, 'agent');

  const stats = computeStats(root, agent);

  if (json) {
    console.log(JSON.stringify(stats, null, 2));
    return;
  }

  // Human readable output
  console.log('ArchRig Stats\n');

  if (agent) {
    console.log(`Agent: ${agent}\n`);
  }

  if (stats.period) {
    console.log(`Period: ${stats.period.first} to ${stats.period.last}\n`);
  }

  console.log('Event totals:');
  const sortedEvents = Object.entries(stats.events).sort((a, b) => b[1] - a[1]);
  for (const [event, count] of sortedEvents) {
    console.log(`  ${event}: ${count}`);
  }
  console.log('');

  if (stats.claims && (stats.claims.verified > 0 || stats.claims.blocked > 0)) {
    console.log('Claims:');
    console.log(`  Verified: ${stats.claims.verified}`);
    console.log(`  Blocked: ${stats.claims.blocked}`);
    if (stats.claims.verifiedRate !== null) {
      console.log(`  Verified rate: ${(stats.claims.verifiedRate * 100).toFixed(1)}% (verified / total)`);
    }
    if (stats.claims.blockedRate !== null) {
      console.log(`  Blocked rate: ${(stats.claims.blockedRate * 100).toFixed(1)}% (blocked / total)`);
    }
    console.log('');
  }

  if (stats.tools && Object.keys(stats.tools.byAction).length > 0) {
    console.log('Tool decisions by action:');
    for (const [action, count] of Object.entries(stats.tools.byAction)) {
      console.log(`  ${action}: ${count}`);
    }
    console.log('');

    if (Object.keys(stats.tools.byControl).length > 0) {
      console.log('Tool decisions by control:');
      const sortedControls = Object.entries(stats.tools.byControl).sort((a, b) => b[1] - a[1]);
      for (const [control, count] of sortedControls) {
        console.log(`  ${control}: ${count}`);
      }
      console.log('');
    }
  }

  if (stats.hooks && Object.keys(stats.hooks.byAction).length > 0) {
    console.log('Hook decisions by action:');
    for (const [action, count] of Object.entries(stats.hooks.byAction)) {
      console.log(`  ${action}: ${count}`);
    }
    console.log('');

    if (Object.keys(stats.hooks.byControl).length > 0) {
      console.log('Hook decisions by control:');
      const sortedControls = Object.entries(stats.hooks.byControl).sort((a, b) => b[1] - a[1]);
      for (const [control, count] of sortedControls) {
        console.log(`  ${control}: ${count}`);
      }
      console.log('');
    }
  }

  if (stats.gateway && stats.gateway.total > 0) {
    console.log('Gateway:');
    console.log(`  Total requests: ${stats.gateway.total}`);
    console.log(`  Blocked: ${stats.gateway.blocked}`);
    console.log(`  Redacted: ${stats.gateway.redacted}`);
    console.log('');
  }

  if (stats.agents && Object.keys(stats.agents).length > 0 && !agent) {
    console.log('Per-agent breakdown:');
    const sortedAgents = Object.entries(stats.agents).sort((a, b) => b[1].events - a[1].events);
    for (const [agentId, agentStats] of sortedAgents) {
      console.log(`  ${agentId}:`);
      console.log(`    Events: ${agentStats.events}`);
      if (agentStats.tools) {
        console.log(`    Tool calls: ${agentStats.tools}`);
      }
      if (agentStats.claims) {
        console.log(`    Claims verified: ${agentStats.claims.verified}`);
        console.log(`    Claims blocked: ${agentStats.claims.blocked}`);
      }
    }
    console.log('');
  }

  console.log('Formulas:');
  console.log('  Verified rate = verified / (verified + blocked)');
  console.log('  Blocked rate = blocked / (verified + blocked)');
}
