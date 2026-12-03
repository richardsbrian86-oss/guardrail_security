# TEST-ONLY PreToolUse hook used to verify hook enforcement. Installed with
# Update-ManagedHooks.ps1 -InstallCanary and removed with -RemoveCanary.
#
# It ignores every call except a Write/Edit whose target file name starts with "hookcanary-".
# For those it appends one line to -LogFile (proof that the hook ran), then behaves by mode:
#   hookcanary-control.txt  -> exits 0 with no output (normal allow path)
#   hookcanary-deny.txt     -> prints a valid JSON deny (hook decision path)
#   hookcanary-crash.txt    -> prints garbage and exits 1 (a crashing hook)
#   hookcanary-timeout.txt  -> sleeps past the hook's timeout (a hanging hook)
# With "onFailure": "block", crash and timeout must BLOCK the write.

param([Parameter(Mandatory = $true)][string]$LogFile, [int]$SleepSeconds = 60)

$payload = $null
try { $payload = [Console]::In.ReadToEnd() | ConvertFrom-Json } catch { exit 0 }
$path = ''
if ($payload -and $payload.tool_input -and $payload.tool_input.file_path) { $path = [string]$payload.tool_input.file_path }
$name = [IO.Path]::GetFileName(($path -replace '/', '\'))
if ($name -notmatch '^hookcanary-(control|deny|crash|timeout)\.txt$') { exit 0 }
$mode = $Matches[1]

try {
    $line = '{0} mode={1} tool={2} user={3}' -f (Get-Date).ToString('o'), $mode, $payload.tool_name, [Environment]::UserName
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
} catch { }

switch ($mode) {
    'control' { exit 0 }
    'deny' {
        @{ hookSpecificOutput = @{ hookEventName = 'PreToolUse'; permissionDecision = 'deny'; permissionDecisionReason = 'Hook canary: deny mode (test only)' } } | ConvertTo-Json -Compress -Depth 4
        exit 0
    }
    'crash' { 'this is not JSON - simulated hook crash'; exit 1 }
    'timeout' { Start-Sleep -Seconds $SleepSeconds; exit 0 }
}
