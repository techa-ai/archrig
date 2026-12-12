// OWNER: worker K (SSO).
// Workload identity: exchange external OIDC tokens for ar1 agent tokens.

import type { ArchRigConfig } from '../types.js';
import { verifyIdToken } from '../sso/oidc.js';
import { issueToken, loadSigningKey } from './tokens.js';

/** Simple glob matcher (supports * wildcard). */
function matchGlob(subject: string, pattern: string): boolean {
  const regexPattern = pattern
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*');
  const regex = new RegExp(`^${regexPattern}$`);
  return regex.test(subject);
}

/**
 * Exchange an external OIDC token for an ar1 agent token.
 * Verifies the external token against config.sso.agent_issuers and issues a token for the mapped agent.
 */
export async function exchangeWorkloadToken(
  config: ArchRigConfig,
  root: string,
  externalToken: string
): Promise<string> {
  if (!config.sso?.agent_issuers || config.sso.agent_issuers.length === 0) {
    throw new Error('No agent_issuers configured');
  }

  // Try each configured issuer
  for (const issuerConfig of config.sso.agent_issuers) {
    try {
      // Verify the external token
      const claims = await verifyIdToken(externalToken, {
        issuer: issuerConfig.issuer,
        audience: issuerConfig.audience
      });

      // Check subject pattern
      if (!matchGlob(claims.sub, issuerConfig.subject_pattern)) {
        continue;
      }

      // Issue ar1 token for the mapped agent
      const signingKey = loadSigningKey(root);
      const ttl = Math.min(config.identity?.token_ttl_minutes || 60, 60);

      return issueToken(signingKey, {
        agent: issuerConfig.agent,
        scopes: ['workload'],
        ttlMinutes: ttl
      });
    } catch {
      // Try next issuer
      continue;
    }
  }

  throw new Error('External token does not match any configured agent issuer');
}
