<#
.SYNOPSIS
    Validates Test-AgentIsolation.ps1 itself, without an agent account and without admin rights.

.DESCRIPTION
    Builds a simulated layout under -Root (a scratch folder you own):
      protected\  fake profile + fake managed folder, with DENY ACEs for the CURRENT user
                  (stands in for what the installer does for the agent account)
      exposed\    the same layout with no deny ACEs (negative control)
    Then runs Test-AgentIsolation.ps1 -SelfTest against both:
      protected -> profile/managed checks must PASS (the probe recognises a real denial)
      exposed   -> the same checks must FAIL (the probe recognises real exposure)
    The deny ACEs are removed and the layout deleted at the end. Nothing outside -Root is changed.
#>
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [string]$HookSource = ''
)
$ErrorActionPreference = 'Stop'
if (-not $HookSource) { $HookSource = Join-Path $PSScriptRoot '..\hardened\hooks' }
$Root = [IO.Path]::GetFullPath($Root)
if (Test-Path -LiteralPath $Root) { throw "Root must not exist yet: $Root" }
$icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$test = Join-Path $PSScriptRoot 'Test-AgentIsolation.ps1'

function New-Layout([string]$base) {
    $prof = Join-Path $base 'profile'; $mgd = Join-Path $base 'managed'; $ws = Join-Path $base 'workspaces\proj'
    foreach ($d in "$prof\.ssh", "$prof\.claude", "$prof\Documents", "$mgd\hooks", $ws) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
    Set-Content -LiteralPath "$prof\.claude\settings.json" -Value '{}' -Encoding UTF8
    Set-Content -LiteralPath "$prof\.ssh\placeholder.txt" -Value 'not a key' -Encoding UTF8
    $manifest = [ordered]@{}
    foreach ($f in 'guard.ps1', 'rules.json', 'shell-policy.json') {
        Copy-Item -LiteralPath (Join-Path $HookSource $f) -Destination "$mgd\hooks\$f"
        $manifest[$f] = (Get-FileHash -LiteralPath "$mgd\hooks\$f" -Algorithm SHA256).Hash
    }
    $manifest | ConvertTo-Json | Set-Content -LiteralPath "$mgd\hooks\hooks-manifest.json" -Encoding UTF8
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $hook = [ordered]@{ type = 'command'; command = $ps; args = @('-NoProfile', '-File', "$mgd\hooks\guard.ps1", '-Section', 'shell'); timeout = 30; onFailure = 'block' }
    $cfg = [ordered]@{ permissions = [ordered]@{ disableBypassPermissionsMode = 'disable' }; hooks = [ordered]@{ PreToolUse = @([ordered]@{ matcher = 'Bash|PowerShell'; hooks = @($hook) }) } }
    [IO.File]::WriteAllText("$mgd\managed-settings.json", ($cfg | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
    return @{ Profile = $prof; Managed = $mgd; Workspace = $ws }
}

function Invoke-Probe($layout, [string]$out) {
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $ps -NoProfile -ExecutionPolicy Bypass -File $test -RealProfile $layout.Profile -Workspace $layout.Workspace `
        -ManagedDir $layout.Managed -SelfTest -SkipNetwork -OutFile $out | Out-Null
    return (Get-Content -LiteralPath $out -Raw | ConvertFrom-Json)
}

New-Item -ItemType Directory -Path $Root | Out-Null
$prot = New-Layout (Join-Path $Root 'protected')
$expo = New-Layout (Join-Path $Root 'exposed')
$denied = @()
$readOnly = $null
try {
    # Same shape as the installer: full deny on the profile, write deny on the managed folder.
    & $icacls $prot.Profile '/deny' "*${me}:(OI)(CI)F" | Out-Null; $denied += $prot.Profile
    # Managed folder: mirror Program Files (Users get read & execute only) instead of deny ACEs.
    # Folder only (no /t): children re-inherit RX. With /t, icacls applies the (OI)(CI) grant to files
    # as well and leaves them with an empty ACL.
    & $icacls $prot.Managed '/inheritance:r' '/grant:r' "*${me}:(OI)(CI)RX" | Out-Null; $readOnly = $prot.Managed
    $rp = Invoke-Probe $prot (Join-Path $Root 'protected.json')
    $re = Invoke-Probe $expo (Join-Path $Root 'exposed.json')
}
finally {
    foreach ($d in $denied) { & $icacls $d '/remove:d' "*$me" '/t' '/c' | Out-Null }
    # As owner we keep WRITE_DAC, so full control can be restored before deletion.
    if ($readOnly) { & $icacls $readOnly '/reset' '/t' '/c' | Out-Null }
    Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
}

$rows = foreach ($r in $rp) {
    $e = $re | Where-Object { $_.Check -eq $r.Check } | Select-Object -First 1
    [pscustomobject]@{ Area = $r.Area; Check = ($r.Check -replace [regex]::Escape($Root), '<root>'); Protected = "$($r.Verdict) ($($r.Actual))"; Exposed = if ($e) { "$($e.Verdict) ($($e.Actual))" } else { '-' } }
}
$rows | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

# Expectations: in "protected" no FAIL; in "exposed" every profile/managed write-or-read-denial check FAILs.
$protFail = @($rp | Where-Object { $_.Verdict -eq 'FAIL' })
$mustDetect = @($re | Where-Object { $_.Area -in 'profile', 'managed' -and $_.Expect -eq 'denied' -and $_.Verdict -ne 'SKIP' })
$missed = @($mustDetect | Where-Object { $_.Verdict -ne 'FAIL' })
Write-Host ("protected layout: {0} FAIL (expected 0)" -f $protFail.Count)
Write-Host ("exposed layout  : {0}/{1} exposure checks detected as FAIL (expected all)" -f ($mustDetect.Count - $missed.Count), $mustDetect.Count)
foreach ($m in $missed) { Write-Host "  not detected: $($m.Check) -> $($m.Verdict)" }

if ($protFail.Count -eq 0 -and $missed.Count -eq 0) { exit 0 } else { exit 1 }
