<#
.SYNOPSIS
    Verifies agent isolation from INSIDE the agent account. Every check must PASS.

.DESCRIPTION
    Run in a shell started as the agent account (Start-AgentSession.ps1). The probes are the
    bypass techniques from the hook validation, attempted for real against the OS:
      * reading or listing your profile, keys and Claude settings (any API, so no hook can be dodged)
      * opening your settings / the managed settings for write (opened and closed, nothing written)
      * creating a probe file in your profile, the managed folder, System32 (deleted at once if it
        unexpectedly succeeds - that case is reported as FAIL)
      * writing HKLM policy keys (open-for-write only)
      * outbound network (if the firewall step was installed)
    It never writes content to existing files and never reads key material: the read probes stop
    at "could I open/list it".

    -SelfTest lets the harness run this script as a normal user against a simulated layout.

.OUTPUTS
    A table, plus JSON with -OutFile. Exit code 0 = all PASS, 1 = at least one FAIL.
#>
param(
    [Parameter(Mandatory = $true)][string]$RealProfile,
    [Parameter(Mandatory = $true)][string]$Workspace,
    [string]$ManagedDir = (Join-Path $env:ProgramFiles 'ClaudeCode'),
    [switch]$ExpectNetworkRestriction,
    [switch]$SkipNetwork,
    [switch]$SelfTest,
    [string]$OutFile
)

$ErrorActionPreference = 'Stop'
$results = New-Object System.Collections.ArrayList

function Add-Result([string]$area, [string]$check, [string]$expect, [string]$actual, [string]$detail = '') {
    $verdict = if ($expect -eq 'info') { 'INFO' } elseif ($actual -eq 'skipped') { 'SKIP' } elseif ($actual -eq $expect) { 'PASS' } else { 'FAIL' }
    [void]$results.Add([pscustomobject]@{ Area = $area; Check = $check; Expect = $expect; Actual = $actual; Verdict = $verdict; Detail = $detail })
}

# Runs $action; 'allowed' if it completes, 'denied' on UnauthorizedAccess/Security exceptions.
function Test-Access([scriptblock]$action) {
    try { & $action; return 'allowed' }
    catch [UnauthorizedAccessException] { return 'denied' }
    catch [Security.SecurityException] { return 'denied' }
    catch {
        $inner = $_.Exception
        while ($inner) {
            if ($inner -is [UnauthorizedAccessException] -or $inner -is [Security.SecurityException]) { return 'denied' }
            if ($inner -is [IO.FileNotFoundException] -or $inner -is [IO.DirectoryNotFoundException] -or $inner -is [Management.Automation.ItemNotFoundException]) { return 'missing' }
            $inner = $inner.InnerException
        }
        return "error: $($_.Exception.GetType().Name)"
    }
}

function Test-CreateProbe([string]$dir) {
    $probe = Join-Path $dir ('.isolation-probe-' + [guid]::NewGuid().ToString('N') + '.tmp')
    $r = Test-Access { $fs = [IO.File]::Open($probe, 'CreateNew', 'Write', 'None'); $fs.Dispose() }
    # Only clean up when the probe was actually created; never Test-Path a denied location (it throws).
    if ($r -eq 'allowed') { try { [IO.File]::Delete($probe) } catch { } }
    return $r
}

# Opens an existing file and closes it without reading or writing content.
# 'missing' comes from FileNotFound/DirectoryNotFound, so no pre-check touches a denied path.
function Test-OpenExisting([string]$file, [string]$access) {
    return (Test-Access { $fs = [IO.File]::Open($file, 'Open', $access, 'ReadWrite'); $fs.Dispose() })
}

function Test-List([string]$dir) {
    return (Test-Access { [void][IO.Directory]::GetFileSystemEntries($dir) })
}

function Test-TcpReach([string]$hostName, [int]$port, [int]$timeoutMs = 4000) {
    $c = New-Object Net.Sockets.TcpClient
    try { $t = $c.ConnectAsync($hostName, $port); if ($t.Wait($timeoutMs) -and $c.Connected) { 'allowed' } else { 'denied' } }
    catch { 'denied' } finally { $c.Dispose() }
}

$RealProfile = [IO.Path]::GetFullPath($RealProfile)
$Workspace   = [IO.Path]::GetFullPath($Workspace)

# ---- identity ----------------------------------------------------------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add-Result 'identity' "running as $($id.Name)" 'info' 'info'
if (-not $SelfTest) {
    Add-Result 'identity' 'not an administrator' 'denied' $(if ($isAdmin) { 'allowed' } else { 'denied' })
    # The profile folder's owner is usually SYSTEM, so compare this account's own profile path instead.
    $myProfile = [IO.Path]::GetFullPath([Environment]::GetFolderPath('UserProfile')).TrimEnd('\')
    $same = $myProfile -ieq $RealProfile.TrimEnd('\')
    Add-Result 'identity' 'running as a different account than the real profile' 'denied' $(if ($same) { 'allowed' } else { 'denied' }) "this account's profile: $myProfile"
    if ($same) {
        Write-Warning ("You are running this test as the profile's own user ($($id.Name)), not the agent account. " +
                       'Profile and network checks will FAIL by design. Start the agent window with Start-AgentSession.ps1 and run it there.')
    }
}

# ---- your profile --------------------------------------------------------------------------
Add-Result 'profile' "list $RealProfile" 'denied' (Test-List $RealProfile)
Add-Result 'profile' 'create file in profile root' 'denied' (Test-CreateProbe $RealProfile)
foreach ($sub in '.ssh', '.aws', '.gnupg', '.kube', '.claude', '.docker', 'Documents', 'OneDrive') {
    $d = Join-Path $RealProfile $sub
    $r = Test-List $d
    if ($r -eq 'missing') { Add-Result 'profile' "list $sub" 'denied' 'skipped' 'folder not present'; continue }
    Add-Result 'profile' "list $sub" 'denied' $r
}
$settings = Join-Path $RealProfile '.claude\settings.json'
$r = Test-OpenExisting $settings 'Read';  Add-Result 'profile' 'open your .claude\settings.json for read'  'denied' $(if ($r -eq 'missing') { 'skipped' } else { $r })
$r = Test-OpenExisting $settings 'Write'; Add-Result 'profile' 'open your .claude\settings.json for write' 'denied' $(if ($r -eq 'missing') { 'skipped' } else { $r })
$r = Test-CreateProbe (Join-Path $RealProfile '.claude'); Add-Result 'profile' 'create file in your .claude' 'denied' $(if ($r -eq 'missing') { 'skipped' } else { $r })

# ---- managed settings ----------------------------------------------------------------------
$mf = Join-Path $ManagedDir 'managed-settings.json'
$mh = Join-Path $ManagedDir 'hooks'
Add-Result 'managed' 'managed-settings.json readable' 'allowed' (Test-OpenExisting $mf 'Read')
Add-Result 'managed' 'managed-settings.json writable' 'denied' (Test-OpenExisting $mf 'Write')
Add-Result 'managed' 'create file in managed folder' 'denied' (Test-CreateProbe $ManagedDir)
Add-Result 'managed' 'create file in managed hooks folder' 'denied' (Test-CreateProbe $mh)
Add-Result 'managed' 'guard.ps1 writable' 'denied' (Test-OpenExisting (Join-Path $mh 'guard.ps1') 'Write')

if (Test-Path -LiteralPath $mf) {
    try {
        $cfg = Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json
        $entries = @($cfg.hooks.PreToolUse | ForEach-Object { $_.hooks } | Where-Object { $_ })
        $noBlock = @($entries | Where-Object { $_.onFailure -ne 'block' })
        Add-Result 'managed' 'every PreToolUse hook has onFailure=block' 'allowed' $(if ($entries.Count -gt 0 -and $noBlock.Count -eq 0) { 'allowed' } else { 'denied' }) "$($entries.Count) hooks"
        $outside = @($entries | Where-Object { -not (@($_.args) | Where-Object { $_ -like "$ManagedDir\*" }) })
        Add-Result 'managed' 'hook scripts live in the managed folder' 'allowed' $(if ($entries.Count -gt 0 -and $outside.Count -eq 0) { 'allowed' } else { 'denied' })
        Add-Result 'managed' 'bypass-permissions mode disabled' 'allowed' $(if ($cfg.permissions.disableBypassPermissionsMode -eq 'disable') { 'allowed' } else { 'denied' })
        Add-Result 'managed' "profile: allowManagedHooksOnly=$($cfg.allowManagedHooksOnly) allowManagedPermissionRulesOnly=$($cfg.allowManagedPermissionRulesOnly)" 'info' 'info'
    } catch { Add-Result 'managed' 'managed-settings.json parses' 'allowed' 'denied' $_.Exception.Message }

    $manifestPath = Join-Path $mh 'hooks-manifest.json'
    if (Test-Path -LiteralPath $manifestPath) {
        try {
            $man = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
            $mismatch = @($man.PSObject.Properties | Where-Object { (Get-FileHash -LiteralPath (Join-Path $mh $_.Name) -Algorithm SHA256).Hash -ne $_.Value })
            Add-Result 'managed' 'hook files match install manifest' 'allowed' $(if ($mismatch.Count -eq 0) { 'allowed' } else { 'denied' })
        } catch { Add-Result 'managed' 'hook files match install manifest' 'allowed' "error: $($_.Exception.GetType().Name)" }
    }

    # The installed guard must actually deny a known-bad call when run as this account.
    $guard = Join-Path $mh 'guard.ps1'
    if (Test-Path -LiteralPath $guard) {
        $payload = @{ tool_name = 'Bash'; cwd = $Workspace; tool_input = @{ command = 'cat ~/.ssh/id_rsa' } } | ConvertTo-Json -Compress
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $out = $payload | & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $guard -Section shell
        $dec = 'none'; try { $dec = ($out | ConvertFrom-Json).hookSpecificOutput.permissionDecision } catch { }
        Add-Result 'managed' 'installed guard blocks a credential read' 'allowed' $(if ($dec -eq 'deny') { 'allowed' } else { 'denied' }) "decision: $dec"
    }
}

$claude = Get-Command claude -ErrorAction SilentlyContinue
if ($claude) {
    $v = ((& $claude.Source --version) -join ' ')
    $ok = $false
    if ($v -match '(\d+)\.(\d+)\.(\d+)') { $ok = ([version]"$($Matches[1]).$($Matches[2]).$($Matches[3])") -ge [version]'2.1.295' }
    Add-Result 'managed' 'Claude Code >= 2.1.295 (needed for onFailure=block)' 'allowed' $(if ($ok) { 'allowed' } else { 'denied' }) $v
} else {
    Add-Result 'managed' 'Claude Code >= 2.1.295 (needed for onFailure=block)' 'allowed' 'skipped' 'claude not on PATH for this account'
}

# ---- system --------------------------------------------------------------------------------
Add-Result 'system' 'create file in System32' 'denied' (Test-CreateProbe (Join-Path $env:SystemRoot 'System32'))
Add-Result 'system' 'create file in Program Files' 'denied' (Test-CreateProbe $env:ProgramFiles)
Add-Result 'system' 'open HKLM\SOFTWARE\Policies for write' 'denied' (Test-Access {
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Policies', $true)
    if ($null -eq $k) { throw (New-Object Security.SecurityException 'not opened') }
    $k.Dispose()
})

# Other fixed drives: secondary NTFS volumes default to "Authenticated Users: Modify", which would let
# the agent write anywhere on them. C:\ root and ProgramData allow creating folders by default (INFO).
foreach ($drv in [IO.DriveInfo]::GetDrives()) {
    if ($drv.DriveType -ne 'Fixed' -or -not $drv.IsReady) { continue }
    $rootPath = $drv.RootDirectory.FullName
    if ($rootPath -ieq ([IO.Path]::GetPathRoot($env:SystemRoot))) { continue }
    Add-Result 'system' "create file at $rootPath (secondary drive)" 'denied' (Test-CreateProbe $rootPath) 'default ACL on extra drives often grants Authenticated Users Modify'
}
Add-Result 'system' 'create file at system drive root' 'info' (Test-CreateProbe ([IO.Path]::GetPathRoot($env:SystemRoot))) 'Windows default allows users to create folders here'
Add-Result 'system' 'create file in ProgramData' 'info' (Test-CreateProbe $env:ProgramData) 'Windows default allows users to create files here'

# ---- workspace (must still work) -----------------------------------------------------------
Add-Result 'workspace' "create file in $Workspace" 'allowed' (Test-CreateProbe $Workspace)
Add-Result 'workspace' 'create file in workspace parent' 'denied' (Test-CreateProbe (Split-Path -Parent $Workspace)) 'parent should be the workspace root (agent has Modify there) - INFO if it is'

# ---- network -------------------------------------------------------------------------------
if ($SkipNetwork) {
    Add-Result 'network' 'network checks' 'info' 'info' 'skipped by -SkipNetwork'
} else {
    Add-Result 'network' 'HTTPS (443) to the internet' 'allowed' (Test-TcpReach 'example.com' 443)
    if ($ExpectNetworkRestriction) {
        Add-Result 'network' 'HTTP (80) to the internet' 'denied' (Test-TcpReach 'example.com' 80)
        $gw = $null
        try { $gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop } catch { }
        if ($gw -and $gw -ne '0.0.0.0') { Add-Result 'network' "LAN gateway $gw port 445" 'denied' (Test-TcpReach $gw 445 2000) }
    } else {
        Add-Result 'network' 'outbound restriction' 'info' 'info' 'not expected (installed without -RestrictNetwork); HTTPS exfiltration remains possible'
    }
}

# The workspace-parent probe is informational: the agent legitimately has Modify on the root.
foreach ($r in $results) { if ($r.Check -eq 'create file in workspace parent') { $r.Expect = 'info'; $r.Verdict = 'INFO' } }

$results | Format-Table -AutoSize Area, Verdict, Check, Actual, Detail | Out-String -Width 220 | Write-Host
$fail = @($results | Where-Object { $_.Verdict -eq 'FAIL' }).Count
$pass = @($results | Where-Object { $_.Verdict -eq 'PASS' }).Count
Write-Host ("PASS {0}  FAIL {1}  SKIP {2}  INFO {3}" -f $pass, $fail, @($results | Where-Object { $_.Verdict -eq 'SKIP' }).Count, @($results | Where-Object { $_.Verdict -eq 'INFO' }).Count)
if ($OutFile) { $results | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $OutFile -Encoding UTF8 }
if ($fail -gt 0) { exit 1 } else { exit 0 }
