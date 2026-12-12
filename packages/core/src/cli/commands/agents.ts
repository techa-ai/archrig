// archrig agents list|verify: the AI agent register (ISM-2134, ISM-2135).
import { existsSync } from 'fs';
import { join } from 'path';
import { loadConfig } from '../../policy/loader.js';
import { AuditLedger } from '../../ledger/index.js';
import { ledgerPath, EVENTS } from '../../runtime/contracts.js';
import { verifyRegister } from '../../identity/register.js';
import { flag } from '../util.js';

export async function run(args: string[]): Promise<void> {
  const sub = args[0];
  const root = process.cwd();
  const config = loadConfig(root, root);
  const agents = config.agents ?? [];
  const lp = ledgerPath(root, config.ledger?.path);
  const ledger = existsSync(lp) ? new AuditLedger(lp) : undefined;
  const seen = (ledger?.entries() ?? []).map((e) => (e.data as { agent?: unknown }).agent).filter((a): a is string => typeof a === 'string');

  if (sub === 'list') {
    if (args.includes('--json')) {
      console.log(JSON.stringify({ agents, seen: [...new Set(seen)] }, null, 2));
      return;
    }
    if (agents.length === 0) console.log('The register is empty. Add agents: to archrig.yaml (see docs).');
    for (const a of agents) {
      console.log(`${a.id}\n  owner: ${a.owner}\n  purpose: ${a.purpose}`);
      if (a.identities?.length) console.log(`  identities: ${a.identities.join(', ')}`);
      if (a.credentials?.length) console.log(`  credentials: ${a.credentials.join(', ')}`);
      console.log(`  tools: ${a.tools?.join(', ') ?? 'org policy'}`);
      if (a.paths?.length) console.log(`  paths: ${a.paths.join(', ')}`);
      if (a.models?.length) console.log(`  models: ${a.models.join(', ')}`);
      if (a.limits) console.log(`  limits: ${Object.entries(a.limits).map(([k, v]) => `${k} ${v}`).join(', ')}`);
      console.log(`  reviewed: ${a.reviewed ?? 'never'}${a.expires ? `, expires ${a.expires}` : ''}`);
    }
    return;
  }

  if (sub === 'verify') {
    const reviewDays = parseInt(flag(args, 'review-days') ?? '90', 10);
    const findings = verifyRegister(config, seen, new Date(), reviewDays);
    for (const f of findings) console.log(`${f.level === 'error' ? 'ERROR' : 'warn '} ${f.agent}: ${f.message}`);
    const errors = findings.filter((f) => f.level === 'error').length;
    console.log(`${agents.length} register entries, ${new Set(seen).size} agents seen in the ledger, ${errors} errors, ${findings.length - errors} warnings`);
    // The check itself is evidence that the register is regularly verified.
    new AuditLedger(lp).append(EVENTS.registerVerified, {
      entries: agents.length, seen: new Set(seen).size, errors, warnings: findings.length - errors,
    });
    if (errors > 0) process.exit(1);
    return;
  }

  console.error('Usage: archrig agents list [--json] | verify [--review-days 90]');
  process.exit(1);
}
