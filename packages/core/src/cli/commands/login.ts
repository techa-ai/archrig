// OWNER: worker K (SSO).

import { loadConfig } from '../../policy/loader.js';
import { deviceFlowLogin, loadSession, deleteSession } from '../../sso/login.js';
import { flag } from '../util.js';
import { verifyIdToken } from '../../sso/oidc.js';
import { issueToken, loadSigningKey } from '../../identity/tokens.js';
import { readFileSync } from 'fs';

export async function run(args: string[]): Promise<void> {
  const root = process.cwd();
  const subcommand = args[0];

  // Handle workload identity exchange
  const workloadFlag = flag(args, 'workload');
  if (workloadFlag) {
    const config = loadConfig(root);
    const tokenInput = workloadFlag === '-' ? await readStdin() : readFileSync(workloadFlag, 'utf-8').trim();

    if (!config.sso?.agent_issuers || config.sso.agent_issuers.length === 0) {
      console.error('Error: No agent_issuers configured in sso section.');
      process.exit(1);
    }

    // Try each issuer
    let matched = false;
    for (const issuerConfig of config.sso.agent_issuers) {
      try {
        const claims = await verifyIdToken(tokenInput, {
          issuer: issuerConfig.issuer,
          audience: issuerConfig.audience
        });

        // Check subject pattern (glob)
        if (!matchGlob(claims.sub, issuerConfig.subject_pattern)) {
          continue;
        }

        // Issue ar1 token for mapped agent
        const signingKey = loadSigningKey(root);
        const ttl = config.identity?.token_ttl_minutes || 60;
        const agentToken = issueToken(signingKey, {
          agent: issuerConfig.agent,
          scopes: ['workload'],
          ttlMinutes: ttl
        });

        console.log(agentToken);
        matched = true;
        break;
      } catch {
        // Try next issuer
        continue;
      }
    }

    if (!matched) {
      console.error('Error: External token does not match any configured agent issuer.');
      process.exit(1);
    }
    return;
  }

  // Status subcommand
  if (subcommand === 'status') {
    const config = loadConfig(root);
    if (!config.sso?.issuer) {
      console.log('SSO not configured.');
      return;
    }

    const session = loadSession(config.sso.issuer);
    if (!session) {
      console.log('Not signed in.');
      return;
    }

    const exp = new Date(session.claims.exp * 1000);
    const now = new Date();
    const expired = exp < now;

    console.log(`Signed in: ${session.claims.email || session.claims.sub}`);
    console.log(`Issuer: ${session.claims.iss}`);
    console.log(`Expires: ${exp.toISOString()} ${expired ? '(EXPIRED)' : ''}`);
    if (session.claims.groups && session.claims.groups.length > 0) {
      console.log(`Groups: ${session.claims.groups.join(', ')}`);
    }
    return;
  }

  // Logout subcommand
  if (subcommand === 'logout') {
    const config = loadConfig(root);
    if (!config.sso?.issuer) {
      console.error('Error: SSO not configured.');
      process.exit(1);
    }

    deleteSession(config.sso.issuer);
    console.log('Signed out.');
    return;
  }

  // Default: login
  const config = loadConfig(root);
  if (!config.sso?.issuer || !config.sso?.client_id) {
    console.error('Error: SSO not configured. Add sso.issuer and sso.client_id to archrig.yaml.');
    process.exit(1);
  }

  const audience = config.sso.audience || config.sso.client_id;

  console.log('Starting device authorization flow...\n');

  try {
    await deviceFlowLogin({
      issuer: config.sso.issuer,
      clientId: config.sso.client_id,
      audience,
      onUserAction: (verificationUri, userCode) => {
        console.log(`Please visit: ${verificationUri}`);
        console.log(`And enter code: ${userCode}\n`);
        console.log('Waiting for authorization...');
      },
      onPolling: (attempt) => {
        if (attempt > 1 && attempt % 5 === 0) {
          process.stdout.write('.');
        }
      }
    });

    console.log('\nSigned in successfully!');

    // Show status
    const session = loadSession(config.sso.issuer);
    if (session) {
      console.log(`User: ${session.claims.email || session.claims.sub}`);
      if (session.claims.groups && session.claims.groups.length > 0) {
        console.log(`Groups: ${session.claims.groups.join(', ')}`);
      }
    }
  } catch (error) {
    console.error(`\nError: ${(error as Error).message}`);
    process.exit(1);
  }
}

/** Simple glob matcher for subject patterns (supports * wildcard). */
function matchGlob(subject: string, pattern: string): boolean {
  const regexPattern = pattern
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*');
  const regex = new RegExp(`^${regexPattern}$`);
  return regex.test(subject);
}

/** Read stdin to string. */
async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString('utf-8').trim();
}
