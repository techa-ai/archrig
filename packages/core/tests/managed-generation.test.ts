import { describe, it, expect } from 'vitest';
import { generateManagedSettings, getManagedSettingsPath, MANAGED_SETTINGS_PATHS } from '../src/compiler/managed';
import { MergedConfig } from '../src/types';

describe('managed settings generation', () => {
  it('generates managed settings with ArchRig hook', () => {
    const config: MergedConfig = {
      org: { name: 'Test Org' },
      tools: { deny: ['rm -rf'] },
      paths: { forbidden: ['.env'] }
    };

    const settings = generateManagedSettings(config);

    expect(settings.hooks.PreToolUse).toBeTruthy();
    expect(settings.hooks.PreToolUse[0].matcher).toBe('*');
    expect(settings.hooks.PreToolUse[0].hooks[0].type).toBe('command');
    expect(settings.hooks.PreToolUse[0].hooks[0].command).toContain('archrig hook claude');
  });

  it('sets allowManagedHooksOnly to lock hooks', () => {
    const config: MergedConfig = {
      org: { name: 'Test Org' }
    };

    const settings = generateManagedSettings(config);

    expect(settings.allowManagedHooksOnly).toBe(true);
  });

  it('sets disableBypassPermissionsMode to disable', () => {
    const config: MergedConfig = {
      org: { name: 'Test Org' }
    };

    const settings = generateManagedSettings(config);

    expect(settings.permissions.disableBypassPermissionsMode).toBe('disable');
  });

  it('sets allowManagedPermissionRulesOnly', () => {
    const config: MergedConfig = {
      org: { name: 'Test Org' }
    };

    const settings = generateManagedSettings(config);

    expect(settings.allowManagedPermissionRulesOnly).toBe(true);
  });

  it('denies forbidden paths for Read and Edit (Edit also covers Write)', () => {
    const config: MergedConfig = {
      org: { name: 'Test Org' },
      paths: { forbidden: ['.env', 'secrets/**'] }
    };

    const settings = generateManagedSettings(config);

    expect(settings.permissions.deny).toContain('Read(.env)');
    expect(settings.permissions.deny).toContain('Edit(.env)');
    expect(settings.permissions.deny).toContain('Read(secrets/**)');
    expect(settings.permissions.deny).toContain('Edit(secrets/**)');
    // Write(path) rules never match in Claude Code, so none are emitted.
    expect(settings.permissions.deny.some((r: string) => r.startsWith('Write('))).toBe(false);
  });

  it('denies Claude Code and MCP tools from config, leaves ArchRig tool names to the hook', () => {
    const config: MergedConfig = {
      org: { name: 'Test Org' },
      tools: { deny: ['WebFetch', 'mcp__github__delete_repo', 'delete_database'] }
    };

    const settings = generateManagedSettings(config);

    expect(settings.permissions.deny).toContain('WebFetch');
    expect(settings.permissions.deny).toContain('mcp__github__delete_repo');
    expect(settings.permissions.deny).not.toContain('delete_database');
    expect(settings.permissions.deny.some((r: string) => r.startsWith('Bash('))).toBe(false);
  });

  it('makes every hook failure block with exit 2', () => {
    const settings = generateManagedSettings({ org: { name: 'Test Org' } } as MergedConfig);
    expect(settings.hooks.PreToolUse[0].hooks[0].command).toBe('npx --no-install archrig hook claude || exit 2');
    const again = generateManagedSettings({ org: { name: 'Test Org' } } as MergedConfig, '/opt/archrig hook claude || exit 2');
    expect(again.hooks.PreToolUse[0].hooks[0].command).toBe('/opt/archrig hook claude || exit 2');
  });

  it('uses custom command path when provided', () => {
    const config: MergedConfig = {
      org: { name: 'Test Org' }
    };

    const settings = generateManagedSettings(config, '/usr/local/bin/archrig hook claude');

    expect(settings.hooks.PreToolUse[0].hooks[0].command).toBe('/usr/local/bin/archrig hook claude || exit 2');
  });

  it('includes $schema reference', () => {
    const config: MergedConfig = {
      org: { name: 'Test Org' }
    };

    const settings = generateManagedSettings(config);

    expect(settings.$schema).toBe('https://json.schemastore.org/claude-code-settings.json');
  });
});

describe('managed settings paths', () => {
  it('provides correct paths for each OS', () => {
    expect(MANAGED_SETTINGS_PATHS.darwin.path).toBe('/Library/Application Support/ClaudeCode/managed-settings.json');
    expect(MANAGED_SETTINGS_PATHS.darwin.os).toBe('macOS');
    expect(MANAGED_SETTINGS_PATHS.darwin.needsAdmin).toBe(true);

    expect(MANAGED_SETTINGS_PATHS.linux.path).toBe('/etc/claude-code/managed-settings.json');
    expect(MANAGED_SETTINGS_PATHS.linux.os).toBe('Linux');
    expect(MANAGED_SETTINGS_PATHS.linux.needsAdmin).toBe(true);

    expect(MANAGED_SETTINGS_PATHS.win32.path).toBe('C:\\Program Files\\ClaudeCode\\managed-settings.json');
    expect(MANAGED_SETTINGS_PATHS.win32.os).toBe('Windows');
    expect(MANAGED_SETTINGS_PATHS.win32.needsAdmin).toBe(true);
  });

  it('allows custom paths', () => {
    const loc = getManagedSettingsPath('/custom/path/managed-settings.json');
    expect(loc.path).toBe('/custom/path/managed-settings.json');
    expect(loc.needsAdmin).toBe(false);
  });
});
