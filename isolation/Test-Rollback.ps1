<#
.SYNOPSIS
    Read-only check of what Install-AgentIsolation.ps1 left on this PC. Run as yourself.

.DESCRIPTION
    -Expect Installed : everything the installer creates must be present.
    -Expect Removed   : after Uninstall-AgentIsolation.ps1, every system change must be gone.
                        The agent account and the workspace are kept by default (INFO only).
    Changes nothing. Exit code 0 = all PASS.
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet('Installed', 'Removed')][string]$Expect,
    [string]$AgentUser = 'claude-agent',
    [string]$WorkspaceRoot = 'C:\AgentWorkspaces',
    [string]$ProtectProfile = $env:USERPROFILE
)
$ErrorActionPreference = 'Stop'
$ManagedDir = Join-Path $env:ProgramFiles 'ClaudeCode'
$rows = New-Object System.Collections.ArrayList
function Check([string]$what, [bool]$present, [string]$whenInstalled, [string]$detail = '') {
    # $whenInstalled: 'present' (must exist when installed, gone when removed) or 'info'
    $verdict = if ($whenInstalled -eq 'info') { 'INFO' } elseif (($Expect -eq 'Installed') -eq $present) { 'PASS' } else { 'FAIL' }
    [void]$rows.Add([pscustomobject]@{ Verdict = $verdict; Item = $what; Present = $present; Detail = $detail })
}

$agentSid = $null
try { $agentSid = (New-Object Security.Principal.NTAccount($AgentUser)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
Check "agent account '$AgentUser'" ([bool]$agentSid) 'info' 'kept by default on uninstall'
Check "workspace $WorkspaceRoot" (Test-Path -LiteralPath $WorkspaceRoot) 'info' 'kept by default on uninstall'

Check 'managed-settings.json' (Test-Path -LiteralPath (Join-Path $ManagedDir 'managed-settings.json')) 'present'
foreach ($f in 'guard.ps1', 'rules.json', 'shell-policy.json', 'hooks-manifest.json') {
    Check "managed hooks\$f" (Test-Path -LiteralPath (Join-Path $ManagedDir "hooks\$f")) 'present'
}
Check 'canary.ps1 (test hook)' (Test-Path -LiteralPath (Join-Path $ManagedDir 'hooks\canary.ps1')) 'info' 'should be absent outside canary tests'
Check 'install state file' (Test-Path -LiteralPath (Join-Path $ManagedDir 'agent-isolation-state.json')) 'present'
$baks = @(Get-ChildItem -LiteralPath $ManagedDir -Filter 'managed-settings.json.bak-*' -ErrorAction SilentlyContinue)
Check 'settings backups (.bak-*)' ($baks.Count -gt 0) 'info' "$($baks.Count) file(s)"
if ($Expect -eq 'Removed') { Check 'C:\Program Files\ClaudeCode folder' (Test-Path -LiteralPath $ManagedDir) 'present' 'removed when empty' }

$fw = @(Get-NetFirewallRule -Group 'Claude Agent Isolation' -ErrorAction SilentlyContinue)
Check 'firewall rules (group "Claude Agent Isolation")' ($fw.Count -gt 0) 'present' "$($fw.Count) rule(s)"

foreach ($sub in '.ssh', '.aws', '.gnupg', '.kube', '.docker', '.claude', '.codex', '.copilot', '.cursor', '.config\gh') {
    $dir = Join-Path $ProtectProfile $sub
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $deny = $false
    if ($agentSid) {
        $deny = [bool](@((Get-Acl -LiteralPath $dir).Access | Where-Object {
            $_.AccessControlType -eq 'Deny' -and -not $_.IsInherited -and
            $(try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $agentSid } catch { $false })
        }).Count)
    }
    Check "deny ACE for agent on $sub" $deny 'present'
}

$rows | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
$fail = @($rows | Where-Object { $_.Verdict -eq 'FAIL' }).Count
Write-Host ("Expect {0}: PASS {1}  FAIL {2}  INFO {3}" -f $Expect, @($rows | Where-Object { $_.Verdict -eq 'PASS' }).Count, $fail, @($rows | Where-Object { $_.Verdict -eq 'INFO' }).Count)
if ($fail) { exit 1 }
