<#
Self-test for Update-ManagedHooks.ps1 and canary.ps1 against a SCRATCH copy of the real
managed-settings.json. Never writes to C:\Program Files. Usage:
  powershell -NoProfile -ExecutionPolicy Bypass -File Test-UpdateManagedHooks.ps1 -Root <new scratch folder>
#>
param([Parameter(Mandatory = $true)][string]$Root)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Root) { throw "Root must not exist: $Root" }
$portfolio = Split-Path -Parent $PSScriptRoot
$hooksSrc = Join-Path $portfolio 'hardened\hooks'
$updater = Join-Path $portfolio 'isolation\Update-ManagedHooks.ps1'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$real = Join-Path $env:ProgramFiles 'ClaudeCode\managed-settings.json'
$results = New-Object System.Collections.ArrayList
function Check([string]$name, [bool]$ok, [string]$detail = '') { [void]$results.Add([pscustomobject]@{ Result = $(if ($ok) { 'PASS' } else { 'FAIL' }); Check = $name; Detail = $detail }) }

$mgd = Join-Path $Root 'managed'; $ws = Join-Path $Root 'ws'; $proj = Join-Path $ws 'demo'
New-Item -ItemType Directory -Force -Path (Join-Path $mgd 'hooks'), $proj | Out-Null
try {
    Copy-Item -LiteralPath $real -Destination (Join-Path $mgd 'managed-settings.json')        # read-only use of the real file
    foreach ($f in 'guard.ps1', 'rules.json', 'shell-policy.json') { Copy-Item (Join-Path $hooksSrc $f) (Join-Path $mgd "hooks\$f") }
    $orig = Get-Content (Join-Path $mgd 'managed-settings.json') -Raw | ConvertFrom-Json
    $origGroups = @($orig.hooks.PreToolUse).Count

    # ---- install canary ------------------------------------------------------------------
    & $updater -ManagedDir $mgd -WorkspaceRoot $ws -CanaryProject demo -InstallCanary -SkipAdminCheck -Confirm:$false | Out-Null
    $cfg = Get-Content (Join-Path $mgd 'managed-settings.json') -Raw | ConvertFrom-Json
    $groups = @($cfg.hooks.PreToolUse)
    $canary = @($groups | Where-Object { @($_.hooks.args) -match 'canary\.ps1$' })
    Check 'install: original hook groups kept' (($groups.Count - $canary.Count) -eq $origGroups) "$origGroups original"
    Check 'install: one canary group added' ($canary.Count -eq 1)
    Check 'install: canary has onFailure=block, timeout 5' ($canary.Count -eq 1 -and $canary[0].hooks[0].onFailure -eq 'block' -and $canary[0].hooks[0].timeout -eq 5)
    Check 'install: allow rule scoped to hookcanary-* only' (@($cfg.permissions.allow | Where-Object { $_ -match '/demo/hookcanary-\*\)$' }).Count -eq 1) ((@($cfg.permissions.allow)) -join ', ')
    Check 'install: other managed keys unchanged' ((@($orig.PSObject.Properties.Name) -join ',') -eq (@($cfg.PSObject.Properties.Name) -join ',') -and $cfg.permissions.disableBypassPermissionsMode -eq 'disable')
    $man = Get-Content (Join-Path $mgd 'hooks\hooks-manifest.json') -Raw | ConvertFrom-Json
    Check 'install: manifest includes canary.ps1' ($man.PSObject.Properties.Name -contains 'canary.ps1')
    Check 'install: backup of managed-settings.json made' (@(Get-ChildItem $mgd -Filter 'managed-settings.json.bak-*').Count -ge 1)

    # ---- canary behaviour ----------------------------------------------------------------
    $canaryPs1 = Join-Path $mgd 'hooks\canary.ps1'; $log = Join-Path $proj 'hookcanary.log'
    function Invoke-Canary([string]$file, [int]$sleep = 60) {
        $payload = @{ tool_name = 'Write'; tool_input = @{ file_path = "$proj\$file"; content = 'ok' } } | ConvertTo-Json -Compress
        $out = $payload | & $ps -NoProfile -ExecutionPolicy Bypass -File $canaryPs1 -LogFile $log -SleepSeconds $sleep
        return [pscustomobject]@{ Out = ($out -join "`n"); Code = $LASTEXITCODE }
    }
    $r = Invoke-Canary 'notes.txt';               Check 'canary: unrelated file ignored (exit 0, no output, no log)' ($r.Code -eq 0 -and -not $r.Out -and -not (Test-Path $log))
    $r = Invoke-Canary 'hookcanary-control.txt';  Check 'canary: control exits 0 with no output' ($r.Code -eq 0 -and -not $r.Out)
    $r = Invoke-Canary 'hookcanary-deny.txt'
    $dec = $null; try { $dec = ($r.Out | ConvertFrom-Json).hookSpecificOutput.permissionDecision } catch { }
    Check 'canary: deny prints a JSON deny' ($dec -eq 'deny')
    $r = Invoke-Canary 'hookcanary-crash.txt';    Check 'canary: crash exits 1 with non-JSON output' ($r.Code -eq 1 -and $r.Out -notmatch '^\s*\{')
    $sw = [Diagnostics.Stopwatch]::StartNew(); $r = Invoke-Canary 'hookcanary-timeout.txt' 7; $sw.Stop()
    Check 'canary: timeout runs past a 5 s hook timeout' ($sw.Elapsed.TotalSeconds -ge 6.5) ("{0:N1} s" -f $sw.Elapsed.TotalSeconds)
    $lines = @(Get-Content $log)
    Check 'canary: log has one line per canary call (4)' ($lines.Count -eq 4) (($lines | ForEach-Object { ($_ -split ' ')[1] }) -join ', ')

    # ---- plain redeploy keeps canary, then remove ------------------------------------------
    & $updater -ManagedDir $mgd -WorkspaceRoot $ws -CanaryProject demo -SkipAdminCheck -Confirm:$false | Out-Null
    $man = Get-Content (Join-Path $mgd 'hooks\hooks-manifest.json') -Raw | ConvertFrom-Json
    Check 'redeploy: canary stays in manifest while installed' ($man.PSObject.Properties.Name -contains 'canary.ps1')

    & $updater -ManagedDir $mgd -WorkspaceRoot $ws -CanaryProject demo -RemoveCanary -SkipAdminCheck -Confirm:$false | Out-Null
    $cfg = Get-Content (Join-Path $mgd 'managed-settings.json') -Raw | ConvertFrom-Json
    Check 'remove: hook groups back to original' (@($cfg.hooks.PreToolUse).Count -eq $origGroups -and -not @(@($cfg.hooks.PreToolUse) | Where-Object { @($_.hooks.args) -match 'canary\.ps1$' }).Count)
    Check 'remove: canary allow rule gone' (-not @($cfg.permissions.allow | Where-Object { $_ -match 'hookcanary' }).Count)
    Check 'remove: canary.ps1 deleted and not in manifest' (-not (Test-Path $canaryPs1) -and -not ((Get-Content (Join-Path $mgd 'hooks\hooks-manifest.json') -Raw | ConvertFrom-Json).PSObject.Properties.Name -contains 'canary.ps1'))
    $origHooks = ($orig.hooks | ConvertTo-Json -Depth 20 -Compress); $nowHooks = ($cfg.hooks | ConvertTo-Json -Depth 20 -Compress)
    Check 'remove: hooks section identical to the original' ($origHooks -eq $nowHooks)
    Check 'remove: permissions section identical to the original' (($orig.permissions | ConvertTo-Json -Depth 20 -Compress) -eq ($cfg.permissions | ConvertTo-Json -Depth 20 -Compress))
}
finally {
    $results | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
}
$fail = @($results | Where-Object { $_.Result -eq 'FAIL' }).Count
Write-Host ("PASS {0}  FAIL {1}" -f (@($results).Count - $fail), $fail)
if ($fail) { exit 1 }
