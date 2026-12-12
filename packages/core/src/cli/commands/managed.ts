import { generateManagedSettings, getManagedSettingsPath, verifyManagedSettings } from '../../compiler/managed.js';
import { loadConfig } from '../../policy/loader.js';
import { mergeLayers } from '../../policy/merger.js';
import { existsSync, writeFileSync } from 'fs';
import { resolve } from 'path';

export async function run(args: string[]): Promise<void> {
  const command = args[0];

  if (command === 'claude') {
    await generateManagedClaude(args.slice(1));
  } else if (command === 'verify') {
    await verifyManaged(args.slice(1));
  } else {
    console.error('Usage: archrig managed claude [--out file] [--command <hook command>]');
    console.error('       archrig managed verify [--file <path>]');
    process.exit(1);
  }
}

async function generateManagedClaude(args: string[]): Promise<void> {
  const configPath = 'archrig.yaml';
  let outPath: string | undefined;
  let commandPath: string | undefined;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out' && i + 1 < args.length) {
      outPath = args[i + 1];
      i++;
    } else if (args[i] === '--command' && i + 1 < args.length) {
      commandPath = args[i + 1];
      i++;
    }
  }

  if (!existsSync(configPath)) {
    console.error(`Error: ${configPath} not found`);
    process.exit(1);
  }

  console.log(`Loading config from ${configPath}...`);
  const config = loadConfig(configPath);
  const merged = mergeLayers(config);

  const settings = generateManagedSettings(merged, commandPath);

  if (outPath) {
    writeFileSync(outPath, JSON.stringify(settings, null, 2));
    console.log(`\nManaged settings written to: ${outPath}`);
  } else {
    console.log('\nGenerated managed settings:\n');
    console.log(JSON.stringify(settings, null, 2));
  }

  console.log('\n=== Installation Instructions ===\n');
  console.log('To deploy these managed settings, place them at the system location for your OS:');
  console.log('');
  console.log('  macOS:   /Library/Application Support/ClaudeCode/managed-settings.json');
  console.log('  Linux:   /etc/claude-code/managed-settings.json');
  console.log('  Windows: C:\\Program Files\\ClaudeCode\\managed-settings.json');
  console.log('');
  console.log('This requires administrator/root privileges.');
  console.log('');
  console.log('What this closes:');
  console.log('  - Users cannot remove or modify the ArchRig PreToolUse hook');
  console.log('  - Users cannot enable bypass permissions mode');
  console.log('  - Users cannot override permission deny rules for forbidden paths');
  console.log('');
  console.log('What remains:');
  console.log('  - Users with local admin rights can edit the managed-settings.json file');
  console.log('  - Users can still modify their own .claude/settings.json (but it will be overridden)');
  console.log('');
  console.log('For stronger enforcement, deploy via MDM (Jamf/Intune) or use server-managed settings.');
  console.log('See: https://code.claude.com/docs/en/managed-settings');
}

async function verifyManaged(args: string[]): Promise<void> {
  let settingsPath: string | undefined;
  let configPath = 'archrig.yaml';

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--file' && i + 1 < args.length) {
      settingsPath = args[i + 1];
      i++;
    }
  }

  if (!settingsPath) {
    try {
      const loc = getManagedSettingsPath();
      settingsPath = loc.path;
    } catch (err: any) {
      console.error('Error: Could not determine managed settings path');
      console.error(err.message);
      process.exit(1);
    }
  }

  if (!existsSync(settingsPath)) {
    console.error(`Error: Managed settings file not found at ${settingsPath}`);
    console.error('Run "archrig managed claude --out <file>" to generate one.');
    process.exit(1);
  }

  let expectedConfig;
  if (existsSync(configPath)) {
    const config = loadConfig(configPath);
    expectedConfig = mergeLayers(config);
  }

  console.log(`Verifying managed settings at: ${settingsPath}\n`);
  const result = verifyManagedSettings(settingsPath, expectedConfig);

  if (result.errors.length > 0) {
    console.log('❌ ERRORS:');
    for (const err of result.errors) {
      console.log(`  - ${err}`);
    }
    console.log('');
  }

  if (result.warnings.length > 0) {
    console.log('⚠️  WARNINGS:');
    for (const warn of result.warnings) {
      console.log(`  - ${warn}`);
    }
    console.log('');
  }

  console.log('Status:');
  console.log(`  ArchRig hook present:        ${result.hookPresent ? '✓' : '✗'}`);
  console.log(`  Hook locked (managed only):  ${result.hookLocked ? '✓' : '✗'}`);
  console.log(`  Permissions locked:          ${result.permissionsLocked ? '✓' : '✗'}`);
  console.log(`  Bypass mode disabled:        ${result.bypassDisabled ? '✓' : '✗'}`);
  if (expectedConfig?.paths?.forbidden?.length) {
    console.log(`  Forbidden paths denied:      ${result.forbiddenPathsDenied ? '✓' : '✗'}`);
  }

  const passed = result.errors.length === 0 &&
    result.hookPresent &&
    result.hookLocked &&
    result.bypassDisabled;

  if (passed) {
    console.log('\n✓ Managed settings verified successfully');
    process.exit(0);
  } else {
    console.log('\n✗ Managed settings verification failed');
    process.exit(1);
  }
}
