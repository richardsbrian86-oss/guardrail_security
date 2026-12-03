<#
.SYNOPSIS
    Sets up OS-level isolation for running Claude Code as a separate, low-privilege Windows account.

.DESCRIPTION
    REVIEW THIS SCRIPT BEFORE RUNNING IT. Run it yourself from an elevated PowerShell.
    Dry run first:   .\Install-AgentIsolation.ps1 -WhatIf      (prints every change, makes none)

    What it changes (each step asks for confirmation unless -Confirm:$false):
      1. Creates local STANDARD user <AgentUser> (never an administrator). You type its password.
      2. Creates <WorkspaceRoot>: inheritance removed; SYSTEM, Administrators and <OwnerUser> full
         control; <AgentUser> Modify. This is the only place the agent can write.
      3. Adds explicit DENY ACEs for <AgentUser> on credential/config folders in <ProtectProfile>
         (defense in depth: your profile is already private by default; the script checks that too).
      4. Installs the hardened hooks + managed-settings.json into C:\Program Files\ClaudeCode.
         MACHINE-WIDE: this also applies to YOUR OWN Claude Code sessions (see -SettingsProfile).
      5. Optional (-RestrictNetwork): outbound firewall rules scoped to <AgentUser> only:
         block LAN/link-local ranges, allow only TCP 443 (and UDP 53) to the internet.
         A safety check rolls these back if they turn out to affect your own account.

    What it does NOT do:
      * It cannot restrict HTTPS destinations by domain on native Windows. For a domain allowlist
        run Claude Code inside WSL2 with sandbox.network.allowedDomains (see README).
      * It does not install Claude Code for the agent account or sign it in.

    Undo everything with Uninstall-AgentIsolation.ps1 (uses the state file this script writes).

.PARAMETER SettingsProfile
    Strict   (default) adds allowManagedHooksOnly and allowManagedPermissionRulesOnly, so the agent
             cannot add its own hooks or "allow" rules. Side effect: YOUR user-level hooks stop running
             and YOUR saved allow rules are ignored; Claude Code will ask more often.
    Standard leaves those two off. The agent could then pre-approve tools in its own settings file.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidatePattern('^[A-Za-z][A-Za-z0-9_-]{2,19}$')]
    [string]$AgentUser = 'claude-agent',

    [string]$WorkspaceRoot = 'C:\AgentWorkspaces',

    [ValidatePattern('^[A-Za-z0-9 ._-]{1,64}$')]
    [string]$OwnerUser = $env:USERNAME,

    [string]$ProtectProfile = $env:USERPROFILE,

    [string]$HookSource = '',      # default: ..\hardened\hooks next to this script

    [ValidateSet('Strict', 'Standard')]
    [string]$SettingsProfile = 'Strict',

    [switch]$RestrictNetwork
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$ManagedDir   = Join-Path $env:ProgramFiles 'ClaudeCode'
$ManagedFile  = Join-Path $ManagedDir 'managed-settings.json'
$ManagedHooks = Join-Path $ManagedDir 'hooks'
$StateFile    = Join-Path $ManagedDir 'agent-isolation-state.json'
$FwGroup      = 'Claude Agent Isolation'
$PsExe        = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$IcaclsExe    = Join-Path $env:SystemRoot 'System32\icacls.exe'
$HookFiles    = @('guard.ps1', 'rules.json', 'shell-policy.json')
$ProtectedSubdirs = @('.ssh', '.aws', '.gnupg', '.kube', '.docker', '.claude', '.codex', '.copilot', '.cursor', '.config\gh')

function Write-Step([string]$text) { Write-Host "`n== $text" -ForegroundColor Cyan }

function Test-IsAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Sid([string]$account) {
    return (New-Object Security.Principal.NTAccount($account)).Translate([Security.Principal.SecurityIdentifier]).Value
}

function Invoke-Icacls([string[]]$arguments) {
    # Argument array, never a command string.
    & $IcaclsExe @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed ($LASTEXITCODE): $($arguments -join ' ')" }
}

function Assert-SafeLocalPath([string]$path, [string]$what) {
    if (-not [IO.Path]::IsPathRooted($path) -or $path -match '\.\.' -or $path -match '^\\\\' -or $path -notmatch '^[A-Za-z]:\\') {
        throw "$what must be an absolute local path without '..': $path"
    }
    $full = [IO.Path]::GetFullPath($path).TrimEnd('\')
    if ($full -match '^[A-Za-z]:$') { throw "$what cannot be a drive root: $path" }
    return $full
}

function Test-TcpReach([string]$hostName, [int]$port, [int]$timeoutMs = 4000) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync($hostName, $port)
        return ($t.Wait($timeoutMs) -and $c.Connected)
    } catch { return $false } finally { $c.Dispose() }
}

# ------------------------------------------------------------------------------------------
# Preconditions
# ------------------------------------------------------------------------------------------
if (-not $WhatIfPreference -and -not (Test-IsAdmin)) {
    throw 'Run this from an elevated PowerShell (Run as administrator), or add -WhatIf for a dry run.'
}
if ($PSVersionTable.PSVersion.Major -lt 5) { throw 'Windows PowerShell 5.1 or later is required.' }

$WorkspaceRoot  = Assert-SafeLocalPath $WorkspaceRoot 'WorkspaceRoot'
$ProtectProfile = Assert-SafeLocalPath $ProtectProfile 'ProtectProfile'
if ($WorkspaceRoot -like "$env:SystemDrive\Users*") { throw 'WorkspaceRoot must not be inside C:\Users (keep it outside every profile).' }
if ($WorkspaceRoot -like "$env:SystemRoot*" -or $WorkspaceRoot -like "$env:ProgramFiles*") { throw 'WorkspaceRoot must not be inside Windows or Program Files.' }

if (-not $HookSource) { $HookSource = Join-Path $PSScriptRoot '..\hardened\hooks' }
$HookSource = [IO.Path]::GetFullPath($HookSource)
foreach ($f in $HookFiles) {
    $p = Join-Path $HookSource $f
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Missing hook file: $p" }
}
foreach ($f in 'rules.json', 'shell-policy.json') { Get-Content -LiteralPath (Join-Path $HookSource $f) -Raw | ConvertFrom-Json | Out-Null }
$tokens = $null; $errs = $null
[void][Management.Automation.Language.Parser]::ParseFile((Join-Path $HookSource 'guard.ps1'), [ref]$tokens, [ref]$errs)
if ($errs -and $errs.Count) { throw "guard.ps1 does not parse: $($errs[0].Message)" }

$ownerSid = Get-Sid $OwnerUser
$state = [ordered]@{
    version = 1; installed = (Get-Date).ToString('o'); agentUser = $AgentUser; workspaceRoot = $WorkspaceRoot
    ownerUser = $OwnerUser; createdUser = $false; createdWorkspace = $false; denyAces = @()
    managedSettingsBackup = $null; managedSettingsPreExisted = $false; installedHooks = $false
    firewallGroup = $null; settingsProfile = $SettingsProfile
}

# The undo record is saved even if a later step fails, so Uninstall-AgentIsolation.ps1 can
# reverse whatever was already done.
function Save-State {
    if ($WhatIfPreference) { return }
    if (-not (Test-Path -LiteralPath $ManagedDir)) { New-Item -ItemType Directory -Path $ManagedDir -Force | Out-Null }
    [IO.File]::WriteAllText($StateFile, ($state | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
}
trap {
    try { Save-State; Write-Warning "Install stopped early. Partial changes are recorded in $StateFile; run Uninstall-AgentIsolation.ps1 to undo them." } catch { }
    break
}

Write-Host "Agent account : $AgentUser"
Write-Host "Workspace root: $WorkspaceRoot"
Write-Host "Owner         : $OwnerUser ($ownerSid)"
Write-Host "Protect       : $ProtectProfile"
Write-Host "Hook source   : $HookSource"
Write-Host "Profile       : $SettingsProfile   Network restriction: $([bool]$RestrictNetwork)"
if ($SettingsProfile -eq 'Strict') {
    Write-Warning ('Strict profile is machine-wide: YOUR user-level hooks (for example audit/track-edits/security-gate) ' +
                   'will stop running and YOUR saved allow rules will be ignored. Use -SettingsProfile Standard to avoid that.')
}

# ------------------------------------------------------------------------------------------
# 1. Agent account
# ------------------------------------------------------------------------------------------
Write-Step "1. Standard local account '$AgentUser'"
$existing = Get-LocalUser -Name $AgentUser -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Account already exists; leaving its password unchanged."
}
elseif ($PSCmdlet.ShouldProcess($AgentUser, 'Create local standard user (you will type the password)')) {
    $pw1 = Read-Host -AsSecureString "Password for $AgentUser"
    $pw2 = Read-Host -AsSecureString 'Repeat password'
    $b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw1); $b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw2)
    try {
        $same = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1) -ceq [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2)
        $len = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1).Length
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1); [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
    }
    if (-not $same) { throw 'Passwords did not match.' }
    if ($len -lt 14) { throw 'Use a password of at least 14 characters.' }
    New-LocalUser -Name $AgentUser -Password $pw1 -PasswordNeverExpires -UserMayNotChangePassword `
        -Description 'Claude Code agent (low privilege)' | Out-Null    # New-LocalUser allows max 48 chars
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $AgentUser    # BUILTIN\Users
    $state.createdUser = $true
}
if (Get-LocalUser -Name $AgentUser -ErrorAction SilentlyContinue) {
    $agentSid = Get-Sid $AgentUser
    $admins = Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $agentSid }
    if ($admins) { throw "$AgentUser is a member of Administrators. Remove it from that group first; isolation is meaningless otherwise." }
    Write-Host "Agent SID: $agentSid (not an administrator)"
} else {
    $agentSid = 'S-1-5-21-0-0-0-0'   # placeholder for -WhatIf output only
}

# ------------------------------------------------------------------------------------------
# 2. Workspace root
# ------------------------------------------------------------------------------------------
Write-Step "2. Workspace root $WorkspaceRoot"
if ($PSCmdlet.ShouldProcess($WorkspaceRoot, "Create; remove inheritance; grant SYSTEM/Administrators/$OwnerUser full, $AgentUser Modify")) {
    if (-not (Test-Path -LiteralPath $WorkspaceRoot)) { New-Item -ItemType Directory -Path $WorkspaceRoot | Out-Null; $state.createdWorkspace = $true }
    Invoke-Icacls @($WorkspaceRoot, '/inheritance:r',
        '/grant:r', '*S-1-5-18:(OI)(CI)F', '/grant:r', '*S-1-5-32-544:(OI)(CI)F',
        '/grant:r', "*${ownerSid}:(OI)(CI)F", '/grant:r', "*${agentSid}:(OI)(CI)M")
    Write-Host 'Workspace ACL set.'
}

# ------------------------------------------------------------------------------------------
# 3. Profile protection (verify + explicit deny ACEs)
# ------------------------------------------------------------------------------------------
Write-Step "3. Protect $ProtectProfile from $AgentUser"
$broad = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545')   # Everyone, Authenticated Users, Users
$acl = Get-Acl -LiteralPath $ProtectProfile
function ConvertTo-SidString($identity) {
    try { return $identity.Translate([Security.Principal.SecurityIdentifier]).Value } catch { return [string]$identity }
}
$wide = @($acl.Access | Where-Object {
    $_.AccessControlType -eq 'Allow' -and ($broad -contains (ConvertTo-SidString $_.IdentityReference))
})
if ($wide.Count -gt 0) {
    Write-Warning ("Your profile folder grants access to a broad group ({0}). The agent could read it. Fix that ACL before relying on isolation." -f (($wide | ForEach-Object { $_.IdentityReference }) -join ', '))
} else { Write-Host 'Profile root is private (no Everyone/Users/Authenticated Users grants).' }

foreach ($sub in $ProtectedSubdirs) {
    $dir = Join-Path $ProtectProfile $sub
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    if ($PSCmdlet.ShouldProcess($dir, "Add DENY full control for $AgentUser")) {
        Invoke-Icacls @($dir, '/deny', "*${agentSid}:(OI)(CI)F")
        $state.denyAces += $dir
        Write-Host "Denied: $dir"
    }
}

# ------------------------------------------------------------------------------------------
# 4. Managed hooks + managed settings (machine-wide)
# ------------------------------------------------------------------------------------------
Write-Step "4. Managed settings in $ManagedDir"
$guardPath = Join-Path $ManagedHooks 'guard.ps1'
function New-HookEntry([string]$section, [string]$status) {
    [ordered]@{
        type          = 'command'
        command       = $PsExe
        args          = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $guardPath, '-Section', $section)
        timeout       = 30
        onFailure     = 'block'          # a crashed or timed-out guard blocks the call (Claude Code v2.1.295+)
        statusMessage = $status
    }
}
$settings = [ordered]@{
    permissions = [ordered]@{
        disableBypassPermissionsMode = 'disable'
        deny = @(
            'Read(~/.ssh/**)', 'Edit(~/.ssh/**)', 'Read(~/.aws/**)', 'Edit(~/.aws/**)',
            'Read(~/.gnupg/**)', 'Read(~/.kube/**)', 'Read(~/.docker/config.json)',
            'Read(~/.claude/.credentials.json)', 'Edit(~/.claude/settings.json)', 'Edit(~/.claude/settings.local.json)',
            'Edit(~/.claude/hooks/**)', 'Edit(//c/Program Files/ClaudeCode/**)'
        )
    }
    hooks = [ordered]@{
        PreToolUse = @(
            [ordered]@{ matcher = 'Bash|PowerShell'; hooks = @((New-HookEntry 'shell' 'Guardrail: checking command...')) },
            [ordered]@{ matcher = 'Write|Edit|NotebookEdit'; hooks = @((New-HookEntry 'paths' 'Guardrail: checking write target...'), (New-HookEntry 'secrets' 'Guardrail: scanning for secrets...')) },
            [ordered]@{ matcher = 'mcp__.*|Artifact|Agent|Workflow|CronCreate|RemoteTrigger|PushNotification|SendMessage'; hooks = @((New-HookEntry 'any' 'Guardrail: checking external action...')) }
        )
    }
}
if ($SettingsProfile -eq 'Strict') {
    $settings.allowManagedHooksOnly = $true
    $settings.allowManagedPermissionRulesOnly = $true
}
$json = $settings | ConvertTo-Json -Depth 10
Write-Host 'managed-settings.json to be written:'
Write-Host $json

if ($PSCmdlet.ShouldProcess($ManagedDir, 'Install hooks and write managed-settings.json (applies to every user on this PC)')) {
    if (-not (Test-Path -LiteralPath $ManagedHooks)) { New-Item -ItemType Directory -Path $ManagedHooks -Force | Out-Null }
    $manifest = [ordered]@{}
    foreach ($f in $HookFiles) {
        $src = Join-Path $HookSource $f; $dst = Join-Path $ManagedHooks $f
        Copy-Item -LiteralPath $src -Destination $dst -Force
        $hs = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash; $hd = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
        if ($hs -ne $hd) { throw "Copy verification failed for $f" }
        $manifest[$f] = $hd
    }
    $manifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ManagedHooks 'hooks-manifest.json') -Encoding UTF8
    $state.installedHooks = $true

    if (Test-Path -LiteralPath $ManagedFile) {
        $state.managedSettingsPreExisted = $true
        $bak = "$ManagedFile.bak-" + (Get-Date -Format 'yyyyMMdd-HHmmss')
        Copy-Item -LiteralPath $ManagedFile -Destination $bak
        $state.managedSettingsBackup = $bak
        Write-Warning "Existing managed-settings.json backed up to $bak (it is replaced, not merged)."
    }
    [IO.File]::WriteAllText($ManagedFile, $json, (New-Object Text.UTF8Encoding($false)))

    # The managed folder must be read-only for everyone except SYSTEM/Administrators/TrustedInstaller.
    # Specific write bits only. (Modify/FullControl also contain read bits, so masking with them
    # flagged plain ReadAndExecute grants as "write access".) Generic rights (-1610612736 etc.)
    # are inherit-only templates and are checked via their expanded entries.
    $writeRights = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    $bad = @((Get-Acl -LiteralPath $ManagedDir).Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and (($_.FileSystemRights -band $writeRights) -ne 0) -and
        ($_.IdentityReference.Value -notmatch '(SYSTEM|Administrators|TrustedInstaller|CREATOR OWNER)$')
    })
    if ($bad.Count -gt 0) { Write-Warning ("Unexpected write access on {0}: {1}" -f $ManagedDir, (($bad | ForEach-Object { "$($_.IdentityReference)=$($_.FileSystemRights)" }) -join '; ')) }
    else { Write-Host "$ManagedDir is writable only by SYSTEM/Administrators/TrustedInstaller." }
}

# ------------------------------------------------------------------------------------------
# 5. Optional network restriction
# ------------------------------------------------------------------------------------------
if ($RestrictNetwork) {
    Write-Step "5. Outbound firewall rules for $AgentUser"
    $sddl = "D:(A;;CC;;;$agentSid)"
    $internetV4 = @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255')    # everything except loopback 127/8
    $internetV6 = @('::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')                # everything except ::1
    if ($PSCmdlet.ShouldProcess($FwGroup, "Create outbound block rules scoped to $AgentUser")) {
        $baseline = Test-TcpReach 'example.com' 80
        New-NetFirewallRule -Group $FwGroup -DisplayName 'Claude agent: block LAN and link-local' -Direction Outbound -Action Block `
            -RemoteAddress @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10') `
            -LocalUser $sddl -Profile Any | Out-Null
        New-NetFirewallRule -Group $FwGroup -DisplayName 'Claude agent: block TCP except 443' -Direction Outbound -Action Block `
            -Protocol TCP -RemotePort @('1-442', '444-65535') -RemoteAddress ($internetV4 + $internetV6) -LocalUser $sddl -Profile Any | Out-Null
        New-NetFirewallRule -Group $FwGroup -DisplayName 'Claude agent: block UDP except DNS' -Direction Outbound -Action Block `
            -Protocol UDP -RemotePort @('1-52', '54-65535') -RemoteAddress ($internetV4 + $internetV6) -LocalUser $sddl -Profile Any | Out-Null
        $state.firewallGroup = $FwGroup

        # Safety check: the rules must not affect YOUR account. If port 80 worked before and fails now,
        # -LocalUser was not honored and the rules apply machine-wide -> roll back immediately.
        if ($baseline -and -not (Test-TcpReach 'example.com' 80)) {
            Remove-NetFirewallRule -Group $FwGroup
            $state.firewallGroup = $null
            Write-Warning 'The firewall rules blocked YOUR account too (per-user scoping not honored). They were removed. Use WSL2 sandboxing for network control instead.'
        } elseif (-not $baseline) {
            Write-Warning 'Could not reach example.com:80 before adding rules, so the per-user scoping could not be checked. Run Test-AgentIsolation.ps1 as the agent to verify.'
        } else {
            Write-Host 'Rules added; your own account is unaffected. Verify agent-side blocking with Test-AgentIsolation.ps1.'
        }
    }
}

# ------------------------------------------------------------------------------------------
# State + next steps
# ------------------------------------------------------------------------------------------
if (-not $WhatIfPreference) {
    Save-State
    Write-Host "`nState recorded in $StateFile (used by Uninstall-AgentIsolation.ps1)."
}
Write-Host @"

Next steps
  1. Sign in as $AgentUser once (or use Start-AgentSession.ps1) and install Claude Code for that account.
     It needs v2.1.295 or later for onFailure=block. Sign it in to Claude.
  2. Create a project folder under $WorkspaceRoot and open a session there with Start-AgentSession.ps1.
  3. In that session's shell (as $AgentUser), run:
       .\Test-AgentIsolation.ps1 -RealProfile '$ProtectProfile' -Workspace '<project folder>'
     Every check should PASS before you rely on the isolation.
"@
