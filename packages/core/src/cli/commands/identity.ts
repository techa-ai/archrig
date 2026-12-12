import { loadConfig } from '../../policy/loader.js';
import { checkAgent } from '../../identity/register.js';
import { issueToken, verifyToken, loadSigningKey } from '../../identity/tokens.js';
import { AuditLedger } from '../../ledger/index.js';
import { EVENTS } from '../../runtime/contracts.js';

function parseArgs(args: string[]): Map<string, string> {
  const parsed = new Map<string, string>();
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      const key = args[i].slice(2);
      const value = args[i + 1] || '';
      parsed.set(key, value);
      i++;
    }
  }
  return parsed;
}

export async function run(args: string[]): Promise<void> {
  const subcommand = args[0];

  if (subcommand === 'issue') {
    const params = parseArgs(args.slice(1));
    const agent = params.get('agent');
    if (!agent) {
      console.error('Usage: archrig identity issue --agent <id> [--scopes a,b] [--ttl 30] [--task <id> --tools Read,Edit --paths "src/**"]');
      process.exit(1);
    }

    const scopes = params.get('scopes')?.split(',') || [];
    const ttlMinutes = params.has('ttl') ? parseInt(params.get('ttl') || '60', 10) : 60;
    const list = (k: string) => params.get(k)?.split(',').map((x) => x.trim()).filter(Boolean);
    const taskId = params.get('task');
    if (!taskId && (params.has('tools') || params.has('paths'))) {
      console.error('Error: --tools and --paths belong to a task; add --task <id>');
      process.exit(1);
    }
    const task = taskId ? { id: taskId, tools: list('tools'), paths: list('paths') } : undefined;

    try {
      // The register decides who may get a token at all (ISM-2134).
      try {
        const config = loadConfig(process.cwd());
        const reg = checkAgent(config, agent);
        if (!reg.ok) {
          console.error(`Error: ${reg.reason}`);
          process.exit(1);
        }
      } catch (err) {
        if (!(err instanceof Error && /No archrig.yaml/.test(err.message))) throw err;
      }
      const key = loadSigningKey(process.cwd());
      const token = issueToken(key, { agent, scopes, ttlMinutes, task });

      // Log to ledger
      const ledger = new AuditLedger('.archrig/ledger.jsonl');
      const result = verifyToken(key, token);
      if (result.valid && result.claims) {
        ledger.append(EVENTS.tokenIssued, {
          agent: result.claims.agent,
          jti: result.claims.jti,
          scopes: result.claims.scopes,
          ...(task ? { task } : {})
        });
      }

      console.log(token);
    } catch (err) {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  } else if (subcommand === 'verify') {
    const token = args[1];
    if (!token) {
      console.error('Usage: archrig identity verify <token>');
      process.exit(1);
    }

    try {
      const key = loadSigningKey(process.cwd());
      const result = verifyToken(key, token);

      if (result.valid && result.claims) {
        console.log(JSON.stringify(result.claims, null, 2));
      } else {
        console.error(`Invalid token: ${result.error}`);
        const ledger = new AuditLedger('.archrig/ledger.jsonl');
        ledger.append(EVENTS.tokenRejected, { error: result.error });
        process.exit(1);
      }
    } catch (err) {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  } else {
    console.error('Usage: archrig identity <issue|verify> ...');
    process.exit(1);
  }
}
