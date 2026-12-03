<#
.SYNOPSIS
    Re-deploys the hardened hook files to the managed folder, and optionally installs/removes the
    test-only hook canary. Run elevated. Supports -WhatIf.

.DESCRIPTION
    Default:        copies guard.ps1, rules.json, shell-policy.json from -HookSource and rewrites
                    hooks-manifest.json (managed-settings.json is not touched).
    -InstallCanary: also copies canary.ps1 and adds to managed-settings.json
                      * a PreToolUse "Write|Edit" hook running canary.ps1 (timeout 5 s, onFailure block)
                      * an allow rule for Edit(//c/AgentWorkspaces/<project>/hookcanary-*) only, so
                        non-interactive `claude -p` test runs can write the canary files.
                    A timestamped backup of managed-settings.json is made first.
    -RemoveCanary:  removes both entries and canary.ps1 again (also backs up first).
    The canary ignores every write except files named hookcanary-<mode>.txt.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$HookSource = '',
    [string]$ManagedDir = (Join-Path $env:ProgramFiles 'ClaudeCode'),
    [switch]$InstallCanary,
    [switch]$RemoveCanary,
    [ValidatePattern('^[A-Za-z0-9_-]{1,40}$')][string]$CanaryProject = 'demo',
    [string]$WorkspaceRoot = 'C:\AgentWorkspaces',
    [switch]$SkipAdminCheck      # for the self-test against a scratch folder only
)
$ErrorActionPreference = 'Stop'
if ($InstallCanary -and $RemoveCanary) { throw 'Use -InstallCanary or -RemoveCanary, not both.' }
if (-not $HookSource) { $HookSource = Join-Path $PSScriptRoot '..\hardened\hooks' }
$HookSource = [IO.Path]::GetFullPath($HookSource)
$hooksDir = Join-Path $ManagedDir 'hooks'
$settingsFile = Join-Path $ManagedDir 'managed-settings.json'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $SkipAdminCheck -and -not $WhatIfPreference -and -not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated PowerShell, or add -WhatIf.'
}
if (-not (Test-Path -LiteralPath $settingsFile)) { throw "No managed-settings.json in $ManagedDir. Run Install-AgentIsolation.ps1 first." }

$files = @('guard.ps1', 'rules.json', 'shell-policy.json')
if ($InstallCanary) { $files += 'canary.ps1' }
foreach ($f in $files) { if (-not (Test-Path -LiteralPath (Join-Path $HookSource $f))) { throw "Missing $f in $HookSource" } }
foreach ($f in 'rules.json', 'shell-policy.json') { Get-Content -LiteralPath (Join-Path $HookSource $f) -Raw | ConvertFrom-Json | Out-Null }
foreach ($f in @($files | Where-Object { $_ -like '*.ps1' })) {
    $t = $null; $e = $null
    [void][Management.Automation.Language.Parser]::ParseFile((Join-Path $HookSource $f), [ref]$t, [ref]$e)
    if ($e -and $e.Count) { throw "$f does not parse: $($e[0].Message)" }
}

$project = Join-Path $WorkspaceRoot $CanaryProject
$canaryLog = Join-Path $project 'hookcanary.log'
$canaryPath = Join-Path $hooksDir 'canary.ps1'
$allowRule = 'Edit(//' + ($project.Substring(0, 1).ToLowerInvariant()) + ($project.Substring(2) -replace '\\', '/') + '/hookcanary-*)'

function Test-IsCanaryEntry($group) { return [bool](@($group.hooks | Where-Object { @($_.args) -match 'canary\.ps1$' }).Count) }

if ($PSCmdlet.ShouldProcess($hooksDir, "Copy $($files -join ', ') and rewrite hooks-manifest.json")) {
    $manifest = [ordered]@{}
    foreach ($f in $files) {
        $dst = Join-Path $hooksDir $f
        Copy-Item -LiteralPath (Join-Path $HookSource $f) -Destination $dst -Force
        $manifest[$f] = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
    }
    if ($RemoveCanary -and (Test-Path -LiteralPath $canaryPath)) { Remove-Item -LiteralPath $canaryPath }
    if (-not $RemoveCanary -and -not $InstallCanary -and (Test-Path -LiteralPath $canaryPath)) {
        $manifest['canary.ps1'] = (Get-FileHash -LiteralPath $canaryPath -Algorithm SHA256).Hash
    }
    $manifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $hooksDir 'hooks-manifest.json') -Encoding UTF8
    Write-Host "Deployed: $($files -join ', ')"
}

if ($InstallCanary -or $RemoveCanary) {
    $cfg = Get-Content -LiteralPath $settingsFile -Raw | ConvertFrom-Json
    $groups = @($cfg.hooks.PreToolUse | Where-Object { -not (Test-IsCanaryEntry $_) })
    $allow = @()
    if ($cfg.permissions.PSObject.Properties.Name -contains 'allow') { $allow = @($cfg.permissions.allow | Where-Object { $_ -ne $allowRule }) }
    if ($InstallCanary) {
        if ($project -notmatch '^[A-Za-z]:\\[A-Za-z0-9_.\\-]+$') { throw "Canary project path not allowed: $project" }
        $groups += [pscustomobject]@{
            matcher = 'Write|Edit'
            hooks   = @([pscustomobject]@{
                type = 'command'; command = $ps
                args = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $canaryPath, '-LogFile', $canaryLog)
                timeout = 5; onFailure = 'block'; statusMessage = 'Hook canary (test only)'
            })
        }
        $allow += $allowRule
    }
    $cfg.hooks.PreToolUse = $groups
    $hasAllow = $cfg.permissions.PSObject.Properties.Name -contains 'allow'
    if ($allow.Count -eq 0) { if ($hasAllow) { $cfg.permissions.PSObject.Properties.Remove('allow') } }   # leave no empty list behind
    elseif ($hasAllow) { $cfg.permissions.allow = $allow }
    else { $cfg.permissions | Add-Member -NotePropertyName allow -NotePropertyValue $allow }
    $json = $cfg | ConvertTo-Json -Depth 20
    Write-Host 'managed-settings.json after change:'; Write-Host $json
    $what = if ($InstallCanary) { "Add canary hook + allow rule $allowRule" } else { 'Remove canary hook + allow rule' }
    if ($PSCmdlet.ShouldProcess($settingsFile, $what)) {
        Copy-Item -LiteralPath $settingsFile -Destination ("$settingsFile.bak-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
        [IO.File]::WriteAllText($settingsFile, $json, (New-Object Text.UTF8Encoding($false)))
        Write-Host "Updated $settingsFile (backup made)."
    }
}
