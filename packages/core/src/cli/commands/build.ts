// OWNER: lead
import { loadConfig } from '../../policy/loader.js';
import { mergeLayers, validateMergedConfig } from '../../policy/merger.js';
import { compileConfig } from '../../compiler/index.js';
import { AuditLedger } from '../../ledger/index.js';
import { existsSync } from 'fs';

export async function run(args: string[]): Promise<void> {
  const configPath = args[0] || 'archrig.yaml';
  const outputDir = args[1] || '.';

  console.log(`Loading config from ${configPath}...`);
  const config = loadConfig(configPath);

  console.log('Merging layers...');
  const merged = mergeLayers(config);
  validateMergedConfig(merged);

  console.log(`Compiling to ${outputDir}...`);
  compileConfig(merged, outputDir);

  console.log('Build complete.');

  // Log to audit ledger
  if (existsSync('.archrig')) {
    const ledger = new AuditLedger('.archrig/ledger.jsonl');
    ledger.append('build', { configPath, outputDir });
  }

}
