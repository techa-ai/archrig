import { ArchRigConfig } from '../types.js';
import { readFileSync, existsSync } from 'fs';
import { platform, homedir } from 'os';

export interface ManagedSettingsLocation {
  path: string;
  os: 'macOS' | 'Linux' | 'Windows';
  needsAdmin: boolean;
}

export const MANAGED_SETTINGS_PATHS: Record<string, ManagedSettingsLocation> = {
  darwin: {
    path: '/Library/Application Support/ClaudeCode/managed-settings.json',
    os: 'macOS',
    needsAdmin: true
  },
  linux: {
    path: '/etc/claude-code/managed-settings.json',
    os: 'Linux',
    needsAdmin: true
  },
  win32: {
    path: 'C:\\Program Files\\ClaudeCode\\managed-settings.json',
    os: 'Windows',
    needsAdmin: true
  }
};

export function getManagedSettingsPath(customPath?: string): ManagedSettingsLocation {
  if (customPath) {
    return {
      path: customPath,
      os: platform() === 'darwin' ? 'macOS' : platform() === 'win32' ? 'Windows' : 'Linux',
      needsAdmin: false
    };
  }
  const loc = MANAGED_SETTINGS_PATHS[platform()];
  if (!loc) {
    throw new Error(`Managed settings not supported on platform: ${platform()}`);
  }
  return loc;
}

export function generateManagedSettings(config: ArchRigConfig, commandPath?: string): any {
  // A missing or broken install must block, not allow: Claude Code treats any exit code
  // other than 2 as non blocking, so the command maps every failure to exit 2.
  const base = commandPath || 'npx --no-install archrig hook claude';
  const hookCommand = /\|\|\s*exit 2\s*$/.test(base) ? base : `${base} || exit 2`;

  const settings: any = {
    $schema: 'https://json.schemastore.org/claude-code-settings.json',
    hooks: {
      PreToolUse: [
        {
          matcher: '*',
          hooks: [
            {
              type: 'command',
              command: hookCommand
            }
          ]
        }
      ]
    },
    permissions: {}
  };

  // Claude Code tool names and MCP tools (mcp__server__tool) in tools.deny become deny rules.
  // Other names are ArchRig gateway or MCP proxy tools and are enforced by the hook.
  const claudeTool = /^(?:[A-Z][A-Za-z]+|mcp__[A-Za-z0-9_-]+)$/;
  const toolRules = (config.tools?.deny ?? []).filter((t) => claudeTool.test(t));
  if (toolRules.length) settings.permissions.deny = [...toolRules];

  if (config.paths?.forbidden?.length) {
    if (!settings.permissions.deny) settings.permissions.deny = [];
    for (const pattern of config.paths.forbidden) {
      // Edit rules also cover Write and NotebookEdit; Write(path) rules never match.
      settings.permissions.deny.push(`Read(${pattern})`);
      settings.permissions.deny.push(`Edit(${pattern})`);
    }
  }

  settings.allowManagedHooksOnly = true;
  settings.permissions.disableBypassPermissionsMode = 'disable';
  settings.allowManagedPermissionRulesOnly = true;

  return settings;
}

export interface VerificationResult {
  hookPresent: boolean;
  hookLocked: boolean;
  permissionsLocked: boolean;
  bypassDisabled: boolean;
  forbiddenPathsDenied: boolean;
  errors: string[];
  warnings: string[];
}

export function verifyManagedSettings(settingsPath: string, expectedConfig?: ArchRigConfig): VerificationResult {
  const result: VerificationResult = {
    hookPresent: false,
    hookLocked: false,
    permissionsLocked: false,
    bypassDisabled: false,
    forbiddenPathsDenied: false,
    errors: [],
    warnings: []
  };

  let settings: any;
  try {
    const content = readFileSync(settingsPath, 'utf-8');
    settings = JSON.parse(content);
  } catch (err: any) {
    result.errors.push(`Failed to read or parse ${settingsPath}: ${err.message}`);
    return result;
  }

  if (settings.hooks?.PreToolUse) {
    const archrigHook = settings.hooks.PreToolUse.find((h: any) =>
      (h.matcher === undefined || h.matcher === '*' || h.matcher === '') &&
      h.hooks?.some((hook: any) => hook.type === 'command' && /archrig(\.cmd|\.js)?["']?\s+hook\s+claude\b/.test(hook.command ?? ''))
    );
    if (archrigHook) {
      result.hookPresent = true;
      const cmd = archrigHook.hooks.find((hook: any) => /hook\s+claude/.test(hook.command ?? '')).command as string;
      if (!/\|\|\s*exit 2\s*$/.test(cmd)) result.warnings.push('Hook command does not end with "|| exit 2", so a missing ArchRig install lets tools run');
    } else {
      result.errors.push('ArchRig hook (archrig hook claude, matching every tool) not found in PreToolUse hooks');
    }
  } else {
    result.errors.push('No PreToolUse hooks configured');
  }

  if (settings.allowManagedHooksOnly === true) {
    result.hookLocked = true;
  } else {
    result.warnings.push('allowManagedHooksOnly not set to true (users can add or remove hooks)');
  }

  if (settings.allowManagedPermissionRulesOnly === true) {
    result.permissionsLocked = true;
  } else {
    result.warnings.push('allowManagedPermissionRulesOnly not set to true (users can override permission rules)');
  }

  if (settings.permissions?.disableBypassPermissionsMode === 'disable') {
    result.bypassDisabled = true;
  } else {
    result.warnings.push('permissions.disableBypassPermissionsMode not set to "disable" (users can enable bypass mode)');
  }

  if (expectedConfig?.paths?.forbidden?.length) {
    const deniedPaths = settings.permissions?.deny || [];
    let allForbiddenDenied = true;
    for (const pattern of expectedConfig.paths.forbidden) {
      const readDenied = deniedPaths.some((r: string) => r.includes(`Read(${pattern})`));
      const editDenied = deniedPaths.some((r: string) => r.includes(`Edit(${pattern})`));
      if (!readDenied || !editDenied) {
        allForbiddenDenied = false;
        result.warnings.push(`Forbidden path ${pattern} not fully denied in managed settings`);
      }
    }
    result.forbiddenPathsDenied = allForbiddenDenied;
  }

  // With the default managedSourcesBehavior "first-wins", a higher source replaces this file.
  if (process.platform === 'darwin') {
    for (const plist of ['/Library/Managed Preferences/com.anthropic.claudecode.plist']) {
      if (existsSync(plist)) result.warnings.push(`A configuration profile (${plist}) is present. It outranks managed-settings.json, so this file is ignored unless managedSourcesBehavior is "merge". Check the profile carries the same keys.`);
    }
  }
  result.warnings.push('If your organization also uses server-managed settings from the claude.ai console or an MDM profile, those outrank this file. Run /status in Claude Code to confirm which managed source is in effect.');

  return result;
}
