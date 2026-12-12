# Managed Deployment Guide

This guide covers deploying ArchRig with managed settings that prevent users from bypassing governance rules.

## What This Closes

The managed settings deployment closes the biggest admitted bypass in ArchRig: a user who can edit `.claude/settings.json` can remove the ArchRig hook.

With managed settings in place:

- Users cannot remove or modify the ArchRig PreToolUse hook
- Users cannot enable bypass permissions mode
- Users cannot override permission deny rules for forbidden paths
- The ArchRig hook runs before every tool call with no user opt out

## What Remains

This deployment method has limitations to understand:

- **Local admin rights**: Users with administrator or root access can edit the managed settings file itself
- **User settings files**: Users can still modify their own `.claude/settings.json`, but Claude Code ignores those values when managed settings override them
- **Process termination**: Users can kill the Claude Code process (this is not unique to ArchRig)
- **Alternative tools**: Users can use other AI tools that do not run ArchRig hooks

For stronger enforcement:

- Deploy via MDM (Mobile Device Management) using Jamf, Intune, or Group Policy
- Use server managed settings from the claude.ai admin console
- Implement device management policies that prevent privilege escalation
- Monitor the managed settings file with file integrity monitoring

## Generate Managed Settings

From your project root containing `archrig.yaml`:

```bash
archrig managed claude --out managed-settings.json
```

This generates a `managed-settings.json` file with:

- ArchRig PreToolUse hook registered for all tools
- `allowManagedHooksOnly: true` to prevent users adding or removing hooks
- `permissions.disableBypassPermissionsMode: "disable"` to block bypass mode
- `allowManagedPermissionRulesOnly: true` to enforce managed permission rules
- Permission deny rules for all forbidden paths from your `archrig.yaml`

### Custom Hook Command Path

By default, the hook command is `npx --no-install archrig hook claude || exit 2`. To use an absolute path:

```bash
archrig managed claude --command "/usr/local/bin/archrig hook claude" --out managed-settings.json
```

Using an absolute path is recommended for managed settings since they apply machine wide and may run from directories where `npx` or the local `archrig` installation is not in PATH.

## Installation by Operating System

Place the generated file at the system location for your OS. This requires administrator or root privileges.

### macOS

```bash
sudo mkdir -p "/Library/Application Support/ClaudeCode"
sudo cp managed-settings.json "/Library/Application Support/ClaudeCode/managed-settings.json"
sudo chmod 644 "/Library/Application Support/ClaudeCode/managed-settings.json"
```

#### Deployment with Jamf Pro

1. Create a package containing the managed settings file at the correct path
2. Use Jamf Composer or create a postinstall script:

```bash
#!/bin/bash
mkdir -p "/Library/Application Support/ClaudeCode"
cp "$1/managed-settings.json" "/Library/Application Support/ClaudeCode/managed-settings.json"
chmod 644 "/Library/Application Support/ClaudeCode/managed-settings.json"
```

3. Deploy the package to your Jamf managed devices
4. Create a Smart Group to verify the file exists
5. Use an Extension Attribute to report the file hash

### Linux

```bash
sudo mkdir -p /etc/claude-code
sudo cp managed-settings.json /etc/claude-code/managed-settings.json
sudo chmod 644 /etc/claude-code/managed-settings.json
```

#### Deployment with Configuration Management

**Ansible:**

```yaml
- name: Deploy ArchRig managed settings
  copy:
    src: managed-settings.json
    dest: /etc/claude-code/managed-settings.json
    owner: root
    group: root
    mode: '0644'
  become: yes
```

**Puppet:**

```puppet
file { '/etc/claude-code/managed-settings.json':
  ensure => file,
  source => 'puppet:///modules/archrig/managed-settings.json',
  owner  => 'root',
  group  => 'root',
  mode   => '0644',
}
```

**Chef:**

```ruby
cookbook_file '/etc/claude-code/managed-settings.json' do
  source 'managed-settings.json'
  owner 'root'
  group 'root'
  mode '0644'
  action :create
end
```

### Windows

```powershell
New-Item -Path "C:\Program Files\ClaudeCode" -ItemType Directory -Force
Copy-Item managed-settings.json -Destination "C:\Program Files\ClaudeCode\managed-settings.json"
```

#### Deployment with Intune

1. Package the managed settings file as a Win32 app
2. Create install script `install.ps1`:

```powershell
$targetPath = "C:\Program Files\ClaudeCode\managed-settings.json"
New-Item -Path "C:\Program Files\ClaudeCode" -ItemType Directory -Force
Copy-Item -Path "$PSScriptRoot\managed-settings.json" -Destination $targetPath -Force
```

3. Create detection script `detect.ps1`:

```powershell
$path = "C:\Program Files\ClaudeCode\managed-settings.json"
if (Test-Path $path) {
    Write-Output "Found"
    exit 0
} else {
    exit 1
}
```

4. Upload to Intune and assign to device groups

#### Deployment with Group Policy

1. Place `managed-settings.json` in a network share
2. Create a startup script GPO:

```batch
@echo off
mkdir "C:\Program Files\ClaudeCode" 2>nul
copy /y "\\server\share\managed-settings.json" "C:\Program Files\ClaudeCode\managed-settings.json"
```

3. Link the GPO to your organizational units

## Verification

After deployment, verify that managed settings are active:

```bash
archrig managed verify
```

This checks:

- ArchRig hook is present in PreToolUse hooks
- `allowManagedHooksOnly` is set to true
- `permissions.disableBypassPermissionsMode` is set to "disable"
- `allowManagedPermissionRulesOnly` is set to true
- Forbidden paths from `archrig.yaml` are denied

The command exits with code 0 if verification passes, non zero if it fails.

To verify a file at a custom location:

```bash
archrig managed verify --file /path/to/managed-settings.json
```

### Device Management Compliance

Use `archrig managed verify` in compliance scripts:

**Jamf Extension Attribute:**

```bash
#!/bin/bash
if /usr/local/bin/archrig managed verify > /dev/null 2>&1; then
    echo "<result>Compliant</result>"
else
    echo "<result>Non-Compliant</result>"
fi
```

**Intune Compliance Script:**

```powershell
$result = & archrig managed verify 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Output "Compliant"
    exit 0
} else {
    Write-Output "Non-Compliant"
    exit 1
}
```

## Confirm in Claude Code

Users can verify managed settings are active by running inside Claude Code:

```
/status
```

The output should show `Enterprise managed settings (file)` in the Setting sources line.

## Things to know before rollout

- **Failures block.** The generated hook command ends with `|| exit 2`. Claude Code blocks a tool only when a hook exits with code 2, so without this a missing or broken ArchRig install would let every tool run. Keep it if you pass your own `--command`.
- **One managed source wins.** By default (`managedSourcesBehavior` is `"first-wins"`) Claude Code uses the highest ranked managed source and ignores the rest: server managed settings first, then an MDM profile or the HKLM registry, then `managed-settings.json`. If you already deploy any of the others, put the ArchRig keys there, or set `managedSourcesBehavior` to `"merge"`. Run `/status` on a test machine to see which source is in effect. `archrig managed verify` warns when it finds a macOS profile.
- **Edit rules cover writes.** Claude Code has no working `Write(path)` rule; `Edit(path)` denies Write and NotebookEdit too, so the generated file uses Read and Edit rules only.
- **Only Claude Code tool names become deny rules.** Entries in `tools.deny` such as `WebFetch` or `mcp__server__tool` are copied as deny rules. ArchRig tool names used by the gateway and MCP proxy stay with the hook.
- **Permission rules become managed only.** `allowManagedPermissionRulesOnly` makes Claude Code ignore allow, ask and deny rules from user and project files, so developers get more prompts. That is the point for government use; remove the key if you want developers to keep their own allow rules.

Sources: https://code.claude.com/docs/en/managed-settings, https://code.claude.com/docs/en/settings-reference, https://code.claude.com/docs/en/permissions (read 12 December 2026).

## Alternative Deployment Methods

### MDM Configuration Profile (macOS)

Instead of a file, deploy via a configuration profile with the `com.anthropic.claudecode` preferences domain. A profile your MDM installs and redeploys is harder to tamper with than a file, but a local administrator can still interfere with it, so keep developers off local admin where you can.

### Registry (Windows)

Deploy via Group Policy registry settings at `HKLM\SOFTWARE\Policies\ClaudeCode` with a `Settings` value containing the JSON. This is more tamper resistant than a file.

### Server Managed Settings

For organizations on Claude Enterprise plans, server managed settings deliver policy from the claude.ai admin console and are fetched at runtime. This provides central control without touching each device.

See: https://code.claude.com/docs/en/server-managed-settings

## Documentation References

All settings and deployment methods are documented in the official Claude Code documentation:

- **Managed Settings Overview**: https://code.claude.com/docs/en/managed-settings
- **Settings Reference**: https://code.claude.com/docs/en/settings-reference
- **Hooks Documentation**: https://code.claude.com/docs/en/hooks
- **Permissions System**: https://code.claude.com/docs/en/permissions

### Key Settings Used

- **`allowManagedHooksOnly`**: Restricts hooks to only those in managed settings
  - https://code.claude.com/docs/en/settings-reference#allowmanagedhooksonly
  
- **`permissions.disableBypassPermissionsMode`**: Prevents bypass permissions mode
  - https://code.claude.com/docs/en/settings-reference#permissions-disablebypasspermissionsmode
  - Documented value: `"disable"`
  
- **`allowManagedPermissionRulesOnly`**: Enforces managed permission rules only
  - https://code.claude.com/docs/en/settings-reference#allowmanagedpermissionrulesonly

- **`hooks.PreToolUse`**: Hook that runs before every tool call
  - https://code.claude.com/docs/en/hooks

## Monitoring and Auditing

ArchRig records all hook decisions to the audit ledger. Monitor for:

- Hook decision events (every tool call evaluation)
- Kill switch activations
- Approval actions

View statistics:

```bash
archrig stats
```

The audit ledger at `.archrig/ledger.jsonl` provides a complete record of governance enforcement.

## Rollback

To remove managed settings:

```bash
# macOS
sudo rm "/Library/Application Support/ClaudeCode/managed-settings.json"

# Linux
sudo rm /etc/claude-code/managed-settings.json

# Windows (PowerShell)
Remove-Item "C:\Program Files\ClaudeCode\managed-settings.json"
```

After removing the file, restart Claude Code. The ArchRig hook in project `.claude/settings.json` files will still run, but users can modify or remove it.

## Support for Other AI Agents

This guide covers Claude Code (the official Anthropic CLI). Support for locking hooks in other AI agent systems depends on their own governance features:

- **GitHub Copilot**: Organization policies can restrict Copilot behavior, but hook locking equivalent is not documented
- **Cursor**: Settings can be deployed but equivalent hook locking is not confirmed in public documentation
- **Custom agents**: Implement equivalent controls in your agent runtime

The managed settings approach is specific to Claude Code. For governance across multiple AI tools, consider deploying ArchRig as an MCP proxy (see `archrig mcp-proxy`) or as an API gateway (see `archrig gateway`).
