// OWNER: worker K (SSO changes), worker F (original).

import { listApprovals, getApproval, approve, deny, type SsoIdentity } from '../../approvals/queue.js';
import { flag } from '../util.js';
import { loadConfig } from '../../policy/loader.js';
import { loadSession } from '../../sso/login.js';
import { verifyIdToken } from '../../sso/oidc.js';
import { createHash } from 'crypto';

export async function run(args: string[]): Promise<void> {
  const root = process.cwd();

  const subcommand = args[0];

  if (!subcommand || subcommand === 'list') {
    const all = args.includes('--all');
    const records = listApprovals(root, all ? undefined : 'pending');

    if (records.length === 0) {
      console.log(all ? 'No approvals found.' : 'No pending approvals.');
      return;
    }

    console.log(`${all ? 'All' : 'Pending'} approvals:\n`);
    for (const record of records) {
      console.log(`ID: ${record.id}`);
      console.log(`Status: ${record.status}`);
      console.log(`Agent: ${record.agent}`);
      console.log(`Tool: ${record.tool}`);
      console.log(`Summary: ${record.summary}`);
      if (record.action) console.log(`Action: ${record.action}`);
      console.log(`Created: ${record.createdAt}`);
      console.log(`Approvers: ${record.approvers.length}/${record.minApprovers}`);
      if (record.approvers.length > 0) {
        console.log(`  Approved by: ${record.approvers.join(', ')}`);
      }
      if (record.deniedBy) {
        console.log(`Denied by: ${record.deniedBy}`);
        if (record.reason) console.log(`Reason: ${record.reason}`);
      }
      if (record.consumedAt) {
        console.log(`Consumed: ${record.consumedAt}`);
      }
      console.log('');
    }
    return;
  }

  if (subcommand === 'approve') {
    const id = args[1];
    const approverFlag = flag(args, 'as');

    if (!id) {
      console.error('Usage: archrig approvals approve <id> [--as <name>]');
      process.exit(1);
    }

    // Load config to check if SSO is required
    const config = loadConfig(root);
    const ssoRequired = config.sso?.required || false;

    let approver: string;
    let ssoIdentity: SsoIdentity | undefined;

    if (ssoRequired) {
      // SSO mode: reject --as and use stored session
      if (approverFlag) {
        console.error('Error: --as is not allowed when sso.required is true. Use your SSO session.');
        process.exit(1);
      }

      if (!config.sso?.issuer) {
        console.error('Error: SSO is required but not configured.');
        process.exit(1);
      }

      // Load SSO session
      const session = loadSession(config.sso.issuer);
      if (!session) {
        console.error('Error: No SSO session found. Run "archrig login" first.');
        process.exit(1);
      }

      // Verify token hasn't expired
      try {
        await verifyIdToken(session.idToken, {
          issuer: config.sso.issuer,
          audience: config.sso.audience || config.sso.client_id || ''
        });
      } catch (err) {
        console.error(`Error: SSO token expired or invalid. Run "archrig login" again.`);
        console.error(`Details: ${(err as Error).message}`);
        process.exit(1);
      }

      approver = session.claims.email || session.claims.sub;

      // Check approver group membership
      const approverGroups = config.sso.approver_groups || [];
      if (approverGroups.length > 0) {
        const userGroups = session.claims.groups || [];
        const hasApproverGroup = userGroups.some(g => approverGroups.includes(g));
        if (!hasApproverGroup) {
          console.error('Error: You are not a member of an approver group.');
          console.error(`Required groups: ${approverGroups.join(', ')}`);
          process.exit(1);
        }
      }

      // Build SSO identity
      ssoIdentity = {
        approver,
        issuer: config.sso.issuer,
        subHash: createHash('sha256').update(session.claims.sub).digest('hex'),
        jtiHash: session.claims.jti ? createHash('sha256').update(session.claims.jti).digest('hex') : undefined
      };
    } else {
      // Local mode: require --as
      if (!approverFlag) {
        console.error('Error: --as <name> is required when SSO is not enabled.');
        process.exit(1);
      }
      approver = approverFlag;
    }

    try {
      const record = approve(root, id, approver, ssoIdentity);
      console.log(`Approval ${id} updated.`);
      console.log(`Status: ${record.status}`);
      console.log(`Approvers: ${record.approvers.join(', ')} (${record.approvers.length}/${record.minApprovers})`);
      if (ssoIdentity) {
        console.log(`SSO verified: ${ssoIdentity.approver} (${ssoIdentity.issuer})`);
      }
    } catch (error) {
      console.error(`Error: ${(error as Error).message}`);
      process.exit(1);
    }
    return;
  }

  if (subcommand === 'deny') {
    const id = args[1];
    const approverFlag = flag(args, 'as');
    const reason = flag(args, 'reason');

    if (!id) {
      console.error('Usage: archrig approvals deny <id> [--as <name>] [--reason <text>]');
      process.exit(1);
    }

    // Load config to check if SSO is required
    const config = loadConfig(root);
    const ssoRequired = config.sso?.required || false;

    let approver: string;
    let ssoIdentity: SsoIdentity | undefined;

    if (ssoRequired) {
      // SSO mode: reject --as and use stored session
      if (approverFlag) {
        console.error('Error: --as is not allowed when sso.required is true. Use your SSO session.');
        process.exit(1);
      }

      if (!config.sso?.issuer) {
        console.error('Error: SSO is required but not configured.');
        process.exit(1);
      }

      // Load SSO session
      const session = loadSession(config.sso.issuer);
      if (!session) {
        console.error('Error: No SSO session found. Run "archrig login" first.');
        process.exit(1);
      }

      // Verify token hasn't expired
      try {
        await verifyIdToken(session.idToken, {
          issuer: config.sso.issuer,
          audience: config.sso.audience || config.sso.client_id || ''
        });
      } catch (err) {
        console.error(`Error: SSO token expired or invalid. Run "archrig login" again.`);
        console.error(`Details: ${(err as Error).message}`);
        process.exit(1);
      }

      approver = session.claims.email || session.claims.sub;

      // Check approver group membership
      const approverGroups = config.sso.approver_groups || [];
      if (approverGroups.length > 0) {
        const userGroups = session.claims.groups || [];
        const hasApproverGroup = userGroups.some(g => approverGroups.includes(g));
        if (!hasApproverGroup) {
          console.error('Error: You are not a member of an approver group.');
          console.error(`Required groups: ${approverGroups.join(', ')}`);
          process.exit(1);
        }
      }

      // Build SSO identity
      ssoIdentity = {
        approver,
        issuer: config.sso.issuer,
        subHash: createHash('sha256').update(session.claims.sub).digest('hex'),
        jtiHash: session.claims.jti ? createHash('sha256').update(session.claims.jti).digest('hex') : undefined
      };
    } else {
      // Local mode: require --as
      if (!approverFlag) {
        console.error('Error: --as <name> is required when SSO is not enabled.');
        process.exit(1);
      }
      approver = approverFlag;
    }

    try {
      const record = deny(root, id, approver, reason, ssoIdentity);
      console.log(`Approval ${id} denied by ${record.deniedBy}.`);
      if (record.reason) console.log(`Reason: ${record.reason}`);
      if (ssoIdentity) {
        console.log(`SSO verified: ${ssoIdentity.approver} (${ssoIdentity.issuer})`);
      }
    } catch (error) {
      console.error(`Error: ${(error as Error).message}`);
      process.exit(1);
    }
    return;
  }

  console.error('Unknown subcommand. Usage: archrig approvals [list [--all] | approve <id> [--as <name>] | deny <id> [--as <name>] [--reason <text>]]');
  process.exit(1);
}
