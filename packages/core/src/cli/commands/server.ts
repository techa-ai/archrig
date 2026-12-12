// `archrig server`: hosted control plane.
import { existsSync, readFileSync } from 'fs';
import { join, resolve } from 'path';
import { loadConfig } from '../../policy/loader.js';
import { flag } from '../util.js';
import { startControlPlane } from '../../server/index.js';

export async function run(args: string[]): Promise<void> {
  const dataDir = resolve(flag(args, 'data') || process.env.ARCHRIG_DATA || '.archrig-server');
  const cfgPath = join(dataDir, 'archrig.yaml');
  if (!existsSync(cfgPath)) {
    console.error(`Missing ${cfgPath}. It holds org and sso settings for the control plane.`);
    process.exit(1);
  }
  const config = loadConfig(cfgPath);
  // A token file suits Docker and Kubernetes secrets; the variable wins if both are set.
  const tokenFile = process.env.ARCHRIG_ADMIN_TOKEN_FILE;
  const adminToken = process.env.ARCHRIG_ADMIN_TOKEN || (tokenFile && existsSync(tokenFile) ? readFileSync(tokenFile, 'utf-8').trim() : undefined) || undefined;
  if (tokenFile && !existsSync(tokenFile)) {
    console.error(`ARCHRIG_ADMIN_TOKEN_FILE points to ${tokenFile}, which does not exist.`);
    process.exit(1);
  }
  const demo = process.env.ARCHRIG_DEMO_MODE === '1' || args.includes('--demo');
  if (!adminToken && !config.sso?.issuer && !demo) {
    console.error('Set ARCHRIG_ADMIN_TOKEN or configure sso in archrig.yaml, otherwise nobody can sign in.');
    process.exit(1);
  }
  const port = Number(flag(args, 'port') || process.env.PORT || 8040);
  const host = flag(args, 'host') || process.env.HOST || '127.0.0.1';
  const cp = await startControlPlane({ dataDir, config, port, host, publicUrl: process.env.ARCHRIG_PUBLIC_URL, adminToken, demo, trustedProxy: ['1', 'true'].includes(process.env.ARCHRIG_TRUSTED_PROXY ?? '') });
  console.log(`ArchRig control plane${demo ? ' (public demo mode)' : ''} on http://${host}:${cp.port} (data ${dataDir})`);
  const stop = () => cp.close().then(() => process.exit(0));
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}
