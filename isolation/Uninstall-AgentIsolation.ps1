<#
.SYNOPSIS
    Reverses Install-AgentIsolation.ps1 using the state file it wrote.

.DESCRIPTION
    Run from an elevated PowerShell. Supports -WhatIf.
    Default: removes firewall rules, deny ACEs and managed hooks; restores (or removes) managed-settings.json.
    Keeps the agent account and the workspace (your work) unless you pass -RemoveUser / -RemoveWorkspace.
    The agent's own profile folder (C:\Users\<agent>) is never deleted by this script.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$RemoveUser,
    [switch]$RemoveWorkspace
)

$ErrorActionPreference = 'Stop'
$ManagedDir  = Join-Path $env:ProgramFiles 'ClaudeCode'
$ManagedFile = Join-Path $ManagedDir 'managed-settings.json'
$StateFile   = Join-Path $ManagedDir 'agent-isolation-state.json'
$IcaclsExe   = Join-Path $env:SystemRoot 'System32\icacls.exe'

$p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $WhatIfPreference -and -not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated PowerShell, or add -WhatIf.'
}
if (-not (Test-Path -LiteralPath $StateFile)) { throw "No state file at $StateFile; nothing recorded to undo." }
$state = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
$agentSid = $null
try { $agentSid = (New-Object Security.Principal.NTAccount($state.agentUser)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }

if ($state.firewallGroup -and $PSCmdlet.ShouldProcess($state.firewallGroup, 'Remove firewall rule group')) {
    Remove-NetFirewallRule -Group $state.firewallGroup -ErrorAction SilentlyContinue
}

foreach ($dir in @($state.denyAces)) {
    if ($agentSid -and (Test-Path -LiteralPath $dir) -and $PSCmdlet.ShouldProcess($dir, "Remove DENY ACE for $($state.agentUser)")) {
        & $IcaclsExe $dir '/remove:d' "*$agentSid" | Out-Null
    }
}

if ($PSCmdlet.ShouldProcess($ManagedFile, 'Restore previous managed-settings.json (or remove it)')) {
    if ($state.managedSettingsBackup -and (Test-Path -LiteralPath $state.managedSettingsBackup)) {
        Copy-Item -LiteralPath $state.managedSettingsBackup -Destination $ManagedFile -Force
    } elseif (-not $state.managedSettingsPreExisted -and (Test-Path -LiteralPath $ManagedFile)) {
        Remove-Item -LiteralPath $ManagedFile
    }
}

$hooksDir = Join-Path $ManagedDir 'hooks'
if ($state.installedHooks -and (Test-Path -LiteralPath $hooksDir) -and $PSCmdlet.ShouldProcess($hooksDir, 'Remove managed hook files')) {
    foreach ($f in 'guard.ps1', 'rules.json', 'shell-policy.json', 'canary.ps1', 'hooks-manifest.json') {
        $t = Join-Path $hooksDir $f
        if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t }
    }
    if (-not (Get-ChildItem -LiteralPath $hooksDir -Force)) { Remove-Item -LiteralPath $hooksDir }
}

if ($RemoveWorkspace -and (Test-Path -LiteralPath $state.workspaceRoot) -and
    $PSCmdlet.ShouldProcess($state.workspaceRoot, 'DELETE the workspace folder and everything in it')) {
    Remove-Item -LiteralPath $state.workspaceRoot -Recurse -Force
}

if ($RemoveUser -and $PSCmdlet.ShouldProcess($state.agentUser, 'Delete the local account (its profile folder is left in C:\Users)')) {
    Remove-LocalUser -Name $state.agentUser
}

# Backups written by Update-ManagedHooks.ps1 belong to this install; the one recorded at install
# time (a pre-existing file from before us) is kept.
$baks = @(Get-ChildItem -LiteralPath $ManagedDir -Filter 'managed-settings.json.bak-*' -ErrorAction SilentlyContinue |
          Where-Object { $_.FullName -ne $state.managedSettingsBackup })
if ($baks.Count -and $PSCmdlet.ShouldProcess($ManagedDir, "Remove $($baks.Count) settings backup(s) created by this install")) {
    $baks | Remove-Item -Force
}

if (-not $WhatIfPreference) {
    Remove-Item -LiteralPath $StateFile
    if (-not (Get-ChildItem -LiteralPath $ManagedDir -Force)) { Remove-Item -LiteralPath $ManagedDir }
}
Write-Host 'Uninstall complete. Run Test-Rollback.ps1 to confirm nothing is left over.'
