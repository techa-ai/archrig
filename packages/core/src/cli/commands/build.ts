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
  const written = compileConfig(merged, outputDir);
  for (const w of written) console.log('  ' + w);
  console.log('  .cursor/rules/archrig.mdc, openapi.archrig.json, .github/workflows/archrig.yml');
  console.log('  .claude/settings.json: Claude Code now runs the ArchRig hook before every tool call and blocks if it fails');
  console.log('\nBuild complete. Instruction files guide each AI; the hook, archrig mcp-proxy and archrig gateway enforce the rules.\nNext: see https://archrig.com/docs#enforce');

  // Log to audit ledger
  if (existsSync('.archrig')) {
    const ledger = new AuditLedger('.archrig/ledger.jsonl');
    ledger.append('build', { configPath, outputDir });
  }

}
