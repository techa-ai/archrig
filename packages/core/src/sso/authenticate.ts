// OWNER: worker K (SSO).
// SSO authentication for hosted servers (creates Authenticate implementation).

import type { IncomingMessage } from 'http';
import type { Principal, Authenticate } from '../runtime/contracts.js';
import type { ArchRigConfig } from '../types.js';
import { verifyIdToken } from './oidc.js';
import { verifyToken, loadSigningKey } from '../identity/tokens.js';
import { EVENTS } from '../runtime/contracts.js';

export interface SsoAuthenticateOpts {
  config: ArchRigConfig;
  root: string;
  /** Optional ledger callback for sso_rejected events. */
  onRejected?: (reason: string) => void;
  /** Optional fetch implementation for testing. */
  fetchImpl?: typeof fetch;
}

/** Extract Bearer token from Authorization header. */
function extractBearerToken(req: IncomingMessage): string | null {
  const auth = req.headers.authorization;
  if (!auth) return null;

  const match = /^Bearer\s+(.+)$/i.exec(auth);
  return match ? match[1] : null;
}

/** Map groups to roles based on config. */
function mapGroupsToRoles(groups: string[] | undefined, config: ArchRigConfig): Array<'admin' | 'approver' | 'viewer'> {
  const roles: Array<'admin' | 'approver' | 'viewer'> = ['viewer'];

  if (!groups || groups.length === 0) return roles;

  // Check for admin groups (ending in 'archrig-admins')
  const isAdmin = groups.some(g => g.endsWith('archrig-admins'));
  if (isAdmin) {
    roles.push('admin');
  }

  // Check for approver groups
  const approverGroups = config.sso?.approver_groups || [];
  if (approverGroups.length === 0) {
    // Any signed-in user is an approver if no specific groups configured
    roles.push('approver');
  } else {
    const isApprover = groups.some(g => approverGroups.includes(g));
    if (isApprover) {
      roles.push('approver');
    }
  }

  return roles;
}

/** Create an Authenticate function for SSO + ar1 agent tokens. */
export function createSsoAuthenticate(opts: SsoAuthenticateOpts): Authenticate {
  const { config, root, onRejected, fetchImpl } = opts;

  return async (req: IncomingMessage): Promise<Principal | null> => {
    const token = extractBearerToken(req);
    if (!token) {
      return null;
    }

    // Try ar1 agent token first (starts with 'ar1.')
    if (token.startsWith('ar1.')) {
      try {
        const signingKey = loadSigningKey(root);
        const result = verifyToken(signingKey, token);

        if (result.valid && result.claims) {
          return {
            subject: result.claims.agent,
            roles: ['agent'],
            via: 'agent-token'
          };
        }

        if (onRejected) {
          onRejected(`ar1 token verification failed: ${result.error}`);
        }
        return null;
      } catch (err) {
        if (onRejected) {
          onRejected(`ar1 token error: ${err instanceof Error ? err.message : String(err)}`);
        }
        return null;
      }
    }

    // Try OIDC ID token
    if (!config.sso?.issuer || !config.sso?.audience) {
      if (onRejected) {
        onRejected('SSO not configured');
      }
      return null;
    }

    try {
      const claims = await verifyIdToken(token, {
        issuer: config.sso.issuer,
        audience: config.sso.audience,
        fetchImpl
      });

      const subject = claims.email || claims.sub;
      const roles = mapGroupsToRoles(claims.groups, config);

      return {
        subject,
        roles,
        email: claims.email,
        groups: claims.groups,
        via: 'sso'
      };
    } catch (err) {
      if (onRejected) {
        onRejected(`ID token verification failed: ${err instanceof Error ? err.message : String(err)}`);
      }
      return null;
    }
  };
}
