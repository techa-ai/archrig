// Registry HTTP server (GET /api/registry/:org[/:team]/latest|versions/:n, POST publish).
// OWNER: worker J.

import { IncomingMessage, ServerResponse } from 'http';
import { KeyObject, createPublicKey } from 'crypto';
import { RouteHandler, Authenticate, readJsonBody, sendJson, EVENTS } from '../runtime/contracts.js';
import { PolicyStore, PolicyVersion } from './store.js';
import { Layer } from '../types.js';
import { AuditLedger } from '../ledger/index.js';

export interface RegistryServerOpts {
  dataDir: string;
  authenticate: Authenticate;
  signingKey: KeyObject;
  ledgerPath?: string;
}

/** Validate a layer: only allowed fields, tighten-only rules. */
function validateLayer(layer: Layer): { valid: boolean; error?: string } {
  const allowedKeys = ['tools', 'paths', 'approvals', 'commands', 'data'];
  const unknownKeys = Object.keys(layer).filter(k => !allowedKeys.includes(k));
  if (unknownKeys.length > 0) {
    return { valid: false, error: `Unknown keys in layer: ${unknownKeys.join(', ')}` };
  }

  // tools.allow is forbidden (loosens)
  if (layer.tools?.allow && layer.tools.allow.length > 0) {
    return { valid: false, error: 'tools.allow is forbidden in registry layers (would loosen policy)' };
  }

  // Only deny lists, forbidden paths, approval actions, commands, data.pii rules allowed
  if (layer.tools?.deny) {
    if (!Array.isArray(layer.tools.deny)) {
      return { valid: false, error: 'tools.deny must be an array' };
    }
  }

  if (layer.paths?.forbidden) {
    if (!Array.isArray(layer.paths.forbidden)) {
      return { valid: false, error: 'paths.forbidden must be an array' };
    }
  }

  if (layer.approvals?.actions) {
    if (!Array.isArray(layer.approvals.actions)) {
      return { valid: false, error: 'approvals.actions must be an array' };
    }
  }

  return { valid: true };
}

export function createRegistryHandler(opts: RegistryServerOpts): RouteHandler {
  const store = new PolicyStore(opts.dataDir);
  const ledger = opts.ledgerPath ? new AuditLedger(opts.ledgerPath) : null;

  return async (req: IncomingMessage, res: ServerResponse): Promise<boolean> => {
    const url = new URL(req.url || '/', 'http://localhost');
    // Only serve our own prefix, so other mounted handlers get their requests.
    if (url.pathname !== '/api/registry' && !url.pathname.startsWith('/api/registry/')) return false;

    // Public key endpoint (no auth)
    if (url.pathname === '/api/registry/public-key' && req.method === 'GET') {
      const publicKeyPem = createPublicKey(opts.signingKey).export({ type: 'spki', format: 'pem' }) as string;
      sendJson(res, 200, { public_key: publicKeyPem });
      return true;
    }

    // All other endpoints need auth
    const principal = await opts.authenticate(req);
    if (!principal) {
      sendJson(res, 401, { error: 'authentication required' });
      return true;
    }

    // GET /api/registry/:org/latest or /api/registry/:org/:team/latest
    const latestMatch = url.pathname.match(/^\/api\/registry\/([^/]+)(?:\/([^/]+))?\/latest$/);
    if (latestMatch && req.method === 'GET') {
      if (!principal.roles.includes('viewer') && !principal.roles.includes('agent') && !principal.roles.includes('approver') && !principal.roles.includes('admin')) {
        sendJson(res, 403, { error: 'forbidden' });
        return true;
      }

      const [, org, team] = latestMatch;
      const policy = store.latest(org, team);
      if (!policy) {
        sendJson(res, 404, { error: 'not found' });
        return true;
      }

      sendJson(res, 200, policy);
      return true;
    }

    // GET /api/registry/:org/versions/:n or /api/registry/:org/:team/versions/:n
    const versionMatch = url.pathname.match(/^\/api\/registry\/([^/]+)(?:\/([^/]+))?\/versions\/(\d+)$/);
    if (versionMatch && req.method === 'GET') {
      if (!principal.roles.includes('viewer') && !principal.roles.includes('agent') && !principal.roles.includes('approver') && !principal.roles.includes('admin')) {
        sendJson(res, 403, { error: 'forbidden' });
        return true;
      }

      const [, org, teamOrVersion, versionStr] = versionMatch;
      let team: string | undefined;
      let version: number;

      // Distinguish between /org/versions/n and /org/team/versions/n
      if (versionStr) {
        team = teamOrVersion;
        version = parseInt(versionStr);
      } else {
        version = parseInt(teamOrVersion);
      }

      const policy = store.get(org, team, version);
      if (!policy) {
        sendJson(res, 404, { error: 'not found' });
        return true;
      }

      sendJson(res, 200, policy);
      return true;
    }

    // POST /api/registry/:org or /api/registry/:org/:team (publish)
    const publishMatch = url.pathname.match(/^\/api\/registry\/([^/]+)(?:\/([^/]+))?$/);
    if (publishMatch && req.method === 'POST') {
      if (!principal.roles.includes('admin')) {
        sendJson(res, 403, { error: 'admin role required' });
        return true;
      }

      const [, org, team] = publishMatch;

      let body: unknown;
      try {
        body = await readJsonBody(req);
      } catch (err: any) {
        sendJson(res, err.status || 400, { error: err.message });
        return true;
      }

      if (!body || typeof body !== 'object' || !('layer' in body)) {
        sendJson(res, 400, { error: 'body must contain layer' });
        return true;
      }

      const layer = (body as { layer: Layer }).layer;
      const validation = validateLayer(layer);
      if (!validation.valid) {
        sendJson(res, 400, { error: validation.error });
        return true;
      }

      const policy = store.publish(org, team, layer, opts.signingKey, principal.subject);

      if (ledger) {
        ledger.append(EVENTS.policyPublished, {
          org,
          team: team || null,
          version: policy.version,
          sha256: policy.sha256,
          publishedBy: principal.subject
        });
      }

      sendJson(res, 201, policy);
      return true;
    }

    // Not our path
    return false;
  };
}
