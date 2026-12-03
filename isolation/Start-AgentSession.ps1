<#
.SYNOPSIS
    Opens a PowerShell window running as the agent account in a workspace folder.

.DESCRIPTION
    Run as yourself (no elevation needed). A standard Windows sign-in dialog asks for the agent
    account's password (the dialog is Windows', the script never sees the password as text).
    In the new window, start Claude Code with:  claude
    Everything that session runs - including tests and build scripts - runs with the agent
    account's permissions, which is what makes the isolation independent of the hook.

    -UseRunas uses runas.exe instead of the dialog. runas reads the password from the console,
    which does not work in some terminals (for example VS Code's integrated terminal).
#>
param(
    [Parameter(Mandatory = $true)][string]$Workspace,
    [ValidatePattern('^[A-Za-z][A-Za-z0-9_-]{2,19}$')][string]$AgentUser = 'claude-agent',
    [string]$WorkspaceRoot = 'C:\AgentWorkspaces',
    [switch]$UseRunas,
    # Runs the isolation test automatically in the new window (no typing or pasting needed there).
    [switch]$RunTest,
    [string]$TestScript = 'C:\AgentWorkspaces\_isolation-test\Test-AgentIsolation.ps1'
)
$ErrorActionPreference = 'Stop'

# Only plain local paths under the workspace root: no quotes, spaces or metacharacters reach the command line.
if ($Workspace -notmatch '^[A-Za-z]:\\[A-Za-z0-9_.\\-]+$' -or $Workspace -match '\.\.') {
    throw 'Workspace must be a plain absolute path (letters, digits, _ . - \) without spaces or ..'
}
$full = [IO.Path]::GetFullPath($Workspace).TrimEnd('\')
$root = [IO.Path]::GetFullPath($WorkspaceRoot).TrimEnd('\') + '\'
if (-not ($full + '\').StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or ($full + '\') -eq $root) {
    throw "Workspace must be a folder inside $WorkspaceRoot"
}
if (-not (Test-Path -LiteralPath $full -PathType Container)) { throw "Workspace does not exist: $full" }

$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if ($ps -match '\s') { throw "Unexpected space in PowerShell path: $ps" }
# No embedded double quotes: Windows PowerShell 5.1 does not escape them for native programs.
# powershell -Command joins the remaining arguments, so single quotes are enough.
$command = "Set-Location -LiteralPath '$full'; Write-Host Running as (whoami); Write-Host Start Claude Code with: claude"
if ($RunTest) {
    $realProfile = $env:USERPROFILE
    foreach ($p in $TestScript, $realProfile) {
        if ($p -notmatch '^[A-Za-z]:\\[A-Za-z0-9_.\\-]+$') { throw "Path not allowed on the command line (quotes/spaces): $p" }
    }
    $command += "; & '$TestScript' -RealProfile '$realProfile' -Workspace '$full' -ExpectNetworkRestriction"
}
$account = "$env:COMPUTERNAME\$AgentUser"

if ($UseRunas) {
    & (Join-Path $env:SystemRoot 'System32\runas.exe') "/user:$account" "$ps -NoExit -NoProfile -ExecutionPolicy Bypass -Command $command"
    return
}

$cred = Get-Credential -UserName $account -Message "Password for $account (opens an isolated PowerShell window in $full)"
if (-not $cred) { throw 'Cancelled.' }
# -WorkingDirectory must be a folder the agent can open; the workspace is. -LoadUserProfile gives the
# agent its own profile, so Claude Code keeps its settings and sign-in under C:\Users\$AgentUser.
Start-Process -FilePath $ps -Credential $cred -LoadUserProfile -WorkingDirectory $full `
    -ArgumentList @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $command)
Write-Host "Opened a window as $account. If you don't see it, check the taskbar."
