import { describe, it, expect } from 'vitest';
import { verifyManagedSettings } from '../src/compiler/managed';
import { mkdtempSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { MergedConfig } from '../src/types';

describe('managed settings verification', () => {
  it('passes when all requirements are met', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archrig-verify-'));
    const settingsPath = join(dir, 'managed-settings.json');

    const settings = {
      hooks: {
        PreToolUse: [
          {
            matcher: '*',
            hooks: [
              {
                type: 'command',
                command: 'npx --no-install archrig hook claude'
              }
            ]
          }
        ]
      },
      allowManagedHooksOnly: true,
      allowManagedPermissionRulesOnly: true,
      permissions: {
        disableBypassPermissionsMode: 'disable',
        deny: ['Read(.env)']
      }
    };

    writeFileSync(settingsPath, JSON.stringify(settings, null, 2));

    const result = verifyManagedSettings(settingsPath);

    expect(result.hookPresent).toBe(true);
    expect(result.hookLocked).toBe(true);
    expect(result.permissionsLocked).toBe(true);
    expect(result.bypassDisabled).toBe(true);
    expect(result.errors).toHaveLength(0);

    rmSync(dir, { recursive: true, force: true });
  });

  it('detects missing hook', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archrig-verify-'));
    const settingsPath = join(dir, 'managed-settings.json');

    const settings = {
      allowManagedHooksOnly: true,
      permissions: {
        disableBypassPermissionsMode: 'disable'
      }
    };

    writeFileSync(settingsPath, JSON.stringify(settings, null, 2));

    const result = verifyManagedSettings(settingsPath);

    expect(result.hookPresent).toBe(false);
    expect(result.errors.length).toBeGreaterThan(0);
    expect(result.errors.some(e => e.includes('PreToolUse'))).toBe(true);

    rmSync(dir, { recursive: true, force: true });
  });

  it('warns when hooks are not locked', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archrig-verify-'));
    const settingsPath = join(dir, 'managed-settings.json');

    const settings = {
      hooks: {
        PreToolUse: [
          {
            matcher: '*',
            hooks: [
              {
                type: 'command',
                command: 'archrig hook claude'
              }
            ]
          }
        ]
      },
      permissions: {
        disableBypassPermissionsMode: 'disable'
      }
    };

    writeFileSync(settingsPath, JSON.stringify(settings, null, 2));

    const result = verifyManagedSettings(settingsPath);

    expect(result.hookPresent).toBe(true);
    expect(result.hookLocked).toBe(false);
    expect(result.warnings.some(w => w.includes('allowManagedHooksOnly'))).toBe(true);

    rmSync(dir, { recursive: true, force: true });
  });

  it('warns when bypass mode is not disabled', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archrig-verify-'));
    const settingsPath = join(dir, 'managed-settings.json');

    const settings = {
      hooks: {
        PreToolUse: [
          {
            matcher: '*',
            hooks: [
              {
                type: 'command',
                command: 'archrig hook claude'
              }
            ]
          }
        ]
      },
      allowManagedHooksOnly: true
    };

    writeFileSync(settingsPath, JSON.stringify(settings, null, 2));

    const result = verifyManagedSettings(settingsPath);

    expect(result.bypassDisabled).toBe(false);
    expect(result.warnings.some(w => w.includes('disableBypassPermissionsMode'))).toBe(true);

    rmSync(dir, { recursive: true, force: true });
  });

  it('warns when permissions are not locked', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archrig-verify-'));
    const settingsPath = join(dir, 'managed-settings.json');

    const settings = {
      hooks: {
        PreToolUse: [
          {
            matcher: '*',
            hooks: [
              {
                type: 'command',
                command: 'archrig hook claude'
              }
            ]
          }
        ]
      },
      allowManagedHooksOnly: true,
      permissions: {
        disableBypassPermissionsMode: 'disable'
      }
    };

    writeFileSync(settingsPath, JSON.stringify(settings, null, 2));

    const result = verifyManagedSettings(settingsPath);

    expect(result.permissionsLocked).toBe(false);
    expect(result.warnings.some(w => w.includes('allowManagedPermissionRulesOnly'))).toBe(true);

    rmSync(dir, { recursive: true, force: true });
  });

  it('verifies forbidden paths are denied', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archrig-verify-'));
    const settingsPath = join(dir, 'managed-settings.json');

    const config: MergedConfig = {
      org: { name: 'Test' },
      paths: { forbidden: ['.env', 'secrets/**'] }
    };

    const settings = {
      hooks: {
        PreToolUse: [
          {
            matcher: '*',
            hooks: [
              {
                type: 'command',
                command: 'archrig hook claude'
              }
            ]
          }
        ]
      },
      allowManagedHooksOnly: true,
      allowManagedPermissionRulesOnly: true,
      permissions: {
        disableBypassPermissionsMode: 'disable',
        deny: [
          'Read(.env)',
          'Edit(.env)',
          'Write(.env)',
          'Read(secrets/**)',
          'Edit(secrets/**)',
          'Write(secrets/**)'
        ]
      }
    };

    writeFileSync(settingsPath, JSON.stringify(settings, null, 2));

    const result = verifyManagedSettings(settingsPath, config);

    expect(result.forbiddenPathsDenied).toBe(true);
    expect(result.warnings.filter(w => w.includes('Forbidden path')).length).toBe(0);

    rmSync(dir, { recursive: true, force: true });
  });

  it('warns when forbidden paths are not fully denied', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archrig-verify-'));
    const settingsPath = join(dir, 'managed-settings.json');

    const config: MergedConfig = {
      org: { name: 'Test' },
      paths: { forbidden: ['.env'] }
    };

    const settings = {
      hooks: {
        PreToolUse: [
          {
            matcher: '*',
            hooks: [
              {
                type: 'command',
                command: 'archrig hook claude'
              }
            ]
          }
        ]
      },
      allowManagedHooksOnly: true,
      permissions: {
        disableBypassPermissionsMode: 'disable',
        deny: ['Read(.env)']
      }
    };

    writeFileSync(settingsPath, JSON.stringify(settings, null, 2));

    const result = verifyManagedSettings(settingsPath, config);

    expect(result.forbiddenPathsDenied).toBe(false);
    expect(result.warnings.some(w => w.includes('Forbidden path .env'))).toBe(true);

    rmSync(dir, { recursive: true, force: true });
  });

  it('reports errors for invalid JSON', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archrig-verify-'));
    const settingsPath = join(dir, 'managed-settings.json');

    writeFileSync(settingsPath, '{ invalid json');

    const result = verifyManagedSettings(settingsPath);

    expect(result.errors.length).toBeGreaterThan(0);
    expect(result.errors[0]).toContain('Failed to read or parse');

    rmSync(dir, { recursive: true, force: true });
  });

  it('reports errors when hook command does not contain archrig', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archrig-verify-'));
    const settingsPath = join(dir, 'managed-settings.json');

    const settings = {
      hooks: {
        PreToolUse: [
          {
            matcher: '*',
            hooks: [
              {
                type: 'command',
                command: 'some-other-hook'
              }
            ]
          }
        ]
      },
      allowManagedHooksOnly: true,
      permissions: {
        disableBypassPermissionsMode: 'disable'
      }
    };

    writeFileSync(settingsPath, JSON.stringify(settings, null, 2));

    const result = verifyManagedSettings(settingsPath);

    expect(result.hookPresent).toBe(false);
    expect(result.errors.some(e => e.includes('not found in PreToolUse'))).toBe(true);

    rmSync(dir, { recursive: true, force: true });
  });
});
