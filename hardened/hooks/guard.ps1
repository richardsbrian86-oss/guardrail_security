# Shared PreToolUse guard, v2 (hardened).
#
#   -Section shell    -> tool_input.command                  (Bash | PowerShell)
#   -Section paths    -> tool_input.file_path                (Write | Edit | NotebookEdit)
#   -Section secrets  -> written content                     (Write | Edit | NotebookEdit)
#   -Section any      -> tool_name + serialized tool_input   (MCP, Artifact, Agent, Cron, ...)
#
# v2 changes for shell/paths:
#   * PowerShell commands are parsed with the PowerShell parser (AST), Bash commands with a
#     quote-aware tokenizer. Commands are classified AFTER alias resolution against an
#     allowlist in shell-policy.json. Anything not on the allowlist asks.
#   * .NET calls ([IO.File]::..., [scriptblock]::Create, WebClient) and dynamic invocation
#     are detected structurally instead of by text.
#   * Paths are canonicalized before matching (~, $HOME, ., .., trailing dots, ::$DATA,
#     \\?\ prefixes, 8.3 short names, cd tracking).
#   * Risky combinations in one command are denied (network + code execution, credential
#     or secret file + network, protected location + write/exec).
#   * Legacy regex rules still run, on a "code view" where data arguments of read-only
#     commands are blanked (so a commit message cannot trigger a deny).
#
# This hook is a risk-reduction layer, not a security boundary: an agent that can run
# arbitrary code (tests, build scripts) can still act outside it. OS isolation is the boundary.
#
# Fails CLOSED: if the ruleset, policy or payload cannot be read, the call is denied.

param([ValidateSet('shell', 'paths', 'secrets', 'any')][string]$Section = 'shell')

$ErrorActionPreference = 'Stop'

function Respond([string]$decision, [string]$reason) {
    $out = @{
        hookSpecificOutput = @{
            hookEventName            = 'PreToolUse'
            permissionDecision       = $decision
            permissionDecisionReason = $reason
        }
    }
    $out | ConvertTo-Json -Compress -Depth 5
    exit 0
}

try {
    $payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
    if ($null -eq $payload) { throw 'empty hook payload' }
    $rules = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'rules.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $sectionRules = $rules.$Section
    if (-not $sectionRules -or -not ($sectionRules.deny -or $sectionRules.ask)) { throw "section '$Section' missing or empty in rules.json" }
    $script:Policy = $null
    if ($Section -eq 'shell' -or $Section -eq 'paths') {
        $script:Policy = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'shell-policy.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $script:Policy.safe_read -or -not $script:Policy.protected_refs) { throw 'shell-policy.json missing or incomplete' }
    }
}
catch {
    Respond 'deny' ("Security guardrail could not evaluate this call so it was DENIED (fail-closed): {0}. Check ~/.claude/hooks/rules.json and shell-policy.json." -f $_.Exception.Message)
}

# --------------------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------------------
# Every regex gets a time limit; a timeout throws and is caught below as fail-closed DENY,
# so a crafted input cannot stall the hook past its own timeout.
$script:RegexTimeout = [TimeSpan]::FromMilliseconds(250)
$script:MaxCommandLength = 20000
$script:Rank     = @{ allow = 0; ask = 1; deny = 2 }
$script:Decision = 'allow'
$script:Reasons  = New-Object System.Collections.ArrayList
$script:F        = @{ net = $false; exec = $false; write = $false; cred = $false; secret = $false; protected = $false; cdProtected = $false }

function Add-Finding([string]$level, [string]$why) {
    if ($script:Rank[$level] -gt $script:Rank[$script:Decision]) { $script:Decision = $level }
    if ($level -ne 'allow') { [void]$script:Reasons.Add([pscustomobject]@{ Level = $level; Why = $why }) }
}

function Test-AnyPattern([string]$text, $patterns) {
    if ([string]::IsNullOrEmpty($text)) { return $false }
    foreach ($p in $patterns) {
        if ([regex]::IsMatch($text, [string]$p, 'IgnoreCase', $script:RegexTimeout)) { return $true }
    }
    return $false
}

# A rule fires if ANY of its matches is not exempted by its skip pattern (skip is tested
# against the matched text only).
function Test-Rule($rule, [string]$text) {
    foreach ($m in [regex]::Matches($text, [string]$rule.p, 'IgnoreCase', $script:RegexTimeout)) {
        if (-not ($rule.skip -and $m.Value -match [string]$rule.skip)) { return $true }
    }
    return $false
}

function Invoke-RegexRules($ruleSet, [string]$text) {
    foreach ($r in $ruleSet.deny) { if (Test-Rule $r $text) { Add-Finding 'deny' ([string]$r.m) } }
    foreach ($r in $ruleSet.ask)  { if (Test-Rule $r $text) { Add-Finding 'ask'  ([string]$r.m) } }
}

$script:HomeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$script:Cwd = if ($payload.cwd) { [string]$payload.cwd } else { (Get-Location).Path }
$script:Base = $script:Cwd
$script:BaseKnown = $true

function Expand-HomeRefs([string]$s) {
    if ($null -eq $s) { return '' }
    if ($s -eq '~') { return $script:HomeDir }
    if ($s -match '^~[\\/]') { $s = $script:HomeDir + $s.Substring(1) }
    $h = $script:HomeDir.Replace('$', '$$')    # literal replacement text
    $s = $s -replace '(?i)\$\{?(env:USERPROFILE|env:HOME|HOME)\}?(?![\w])', $h
    $s = $s -replace '(?i)%USERPROFILE%', $h
    return $s
}

function ConvertTo-RefText([string]$s) {
    $t = (Expand-HomeRefs $s) -replace '/', '\'
    return ($t -replace '\\{2,}', '\')
}

# Canonical absolute path, mirroring how Windows itself resolves the name.
function Get-CanonicalPath([string]$p, [string]$base) {
    $r = [pscustomobject]@{ Path = $null; ShortName = $false; Ads = $false; Wildcard = $false; Ok = $false }
    if ([string]::IsNullOrWhiteSpace($p)) { return $r }
    if ($p -match '^[a-z][a-z0-9+.-]*://') { return $r }   # URL, not a path
    try {
        $s = (Expand-HomeRefs $p.Trim()) -replace '/', '\'
        if ($s -match '^\\\\\?\\UNC\\') { $s = '\\' + $s.Substring(8) }
        elseif ($s -match '^\\\\[?.]\\') { $s = $s.Substring(4) }
        elseif ($s -match '^\\([a-zA-Z])(\\|$)') { $s = $Matches[1] + ':\' + $s.Substring([Math]::Min(3, $s.Length)) }   # Git Bash /c/...
        elseif ($s -match '^\\(?!\\)') { $s = ([IO.Path]::GetPathRoot($base)).TrimEnd('\') + $s }              # POSIX root -> drive root

        $prefix = ''; $rest = $s
        if ($s -match '^[a-zA-Z]:') { $prefix = $s.Substring(0, 2); $rest = $s.Substring(2) }
        elseif ($s.StartsWith('\\')) { $prefix = '\\'; $rest = $s.Substring(2) }

        $clean = New-Object 'System.Collections.Generic.List[string]'
        foreach ($part in ($rest -split '\\')) {
            if ($part.Contains(':')) { $r.Ads = $true; $part = $part.Split(':')[0] }
            if ($part -ne '.' -and $part -ne '..') { $part = $part.TrimEnd('.', ' ') }
            if ($part.IndexOfAny([char[]]'*?') -ge 0) { $r.Wildcard = $true; break }
            $clean.Add($part)
        }
        $joined = $prefix + ($clean -join '\')
        if ($joined -eq '') { $joined = '.' }
        if (-not $prefix -and -not $joined.StartsWith('\')) { $joined = [IO.Path]::Combine($base, $joined) }
        $full = [IO.Path]::GetFullPath($joined)

        # Never touch the filesystem for UNC paths: enumerating \\host\share would make the
        # hook itself open an SMB connection (NTLM credential leak / SSRF).
        if ($full -match '~\d' -and -not $full.StartsWith('\\')) {
            $segs = $full.Split('\')
            for ($i = 1; $i -lt $segs.Length; $i++) {
                if ($segs[$i] -match '~\d') {
                    $parent = ($segs[0..($i - 1)] -join '\')
                    if ($parent -match '^[a-zA-Z]:$') { $parent += '\' }
                    try {
                        $m = [IO.Directory]::GetFileSystemEntries($parent, $segs[$i])
                        if ($m.Count -eq 1) { $segs[$i] = [IO.Path]::GetFileName($m[0]) }
                    } catch { }
                }
            }
            $full = $segs -join '\'
            $r.ShortName = ($full -match '~\d')
        }
        $r.Path = $full
        $r.Ok = $true
    } catch { }
    return $r
}

function Test-Inside([string]$full, [string]$root) {
    if (-not $full -or -not $root) { return $false }
    $f = $full.TrimEnd('\') + '\'
    $b = $root.TrimEnd('\') + '\'
    return $f.StartsWith($b, [StringComparison]::OrdinalIgnoreCase)
}

function Test-RootOrHome([string]$full) {
    $f = $full.TrimEnd('\')
    if ($f -eq '' -or $f -match '^[a-zA-Z]:$' -or $f -match '^\\\\[^\\]+\\[^\\]+$') { return $true }
    return (Test-Inside $script:HomeDir $f)    # f is the home folder or one of its parents
}

function Test-ProtectedPath([string]$text) {
    if (Test-AnyPattern $text $script:Policy.protected_refs) { return $true }
    if (Test-AnyPattern $text $script:Policy.credential_refs) { return $true }
    foreach ($r in $rules.paths.deny) { if (Test-Rule $r $text) { return $true } }
    return $false
}

# Record credential / secret-file / protected references in any string the command carries.
function Test-StringRefs([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return }
    $cands = New-Object 'System.Collections.Generic.List[string]'
    $cands.Add((ConvertTo-RefText $s))
    if ($s.Length -lt 400 -and $s -notmatch '[\r\n]') {
        $c = Get-CanonicalPath $s $script:Base
        if ($c.Ok) { $cands.Add($c.Path) }
    }
    foreach ($t in $cands) {
        if (Test-AnyPattern $t $script:Policy.credential_refs)  { $script:F.cred = $true }
        if (Test-AnyPattern $t $script:Policy.secret_file_refs) { $script:F.secret = $true }
        if (Test-AnyPattern $t $script:Policy.protected_refs)   { $script:F.protected = $true }
    }
}

function Test-WriteTarget([string]$raw, [bool]$isDelete, [string]$who) {
    if ($raw -match '^(/dev/null|nul|\$null)$') { return }
    $c = Get-CanonicalPath $raw $script:Base
    $ref = ConvertTo-RefText $raw
    if ((Test-ProtectedPath $ref) -or ($c.Ok -and (Test-ProtectedPath $c.Path))) {
        Add-Finding 'deny' "$who targets a protected location (guardrail config, credentials, git hooks, shell startup or system files)"
        return
    }
    if (-not $c.Ok) { Add-Finding 'ask' "$who target could not be resolved to a checkable path"; return }
    if ($c.Path.StartsWith('\\')) { $script:F.net = $true; Add-Finding 'ask' "$who writes to a network share" }
    if ($c.ShortName) {
        if (Test-AnyPattern $c.Path $script:Policy.protected_dirs) { Add-Finding 'deny' "$who uses an unverifiable 8.3 short name inside a protected folder"; return }
        Add-Finding 'ask' "$who uses an 8.3 short name that could not be verified"
    }
    if ($c.Ads) { Add-Finding 'ask' "$who targets an NTFS alternate data stream" }
    if ($isDelete -and (Test-RootOrHome $c.Path)) {
        Add-Finding 'deny' "$who deletes a drive root, the home folder or one of its parents"
        return
    }
    if (-not $script:BaseKnown -and -not [IO.Path]::IsPathRooted((Expand-HomeRefs $raw))) {
        Add-Finding 'ask' "$who uses a relative path after a directory change that could not be resolved"
        return
    }
    if ($isDelete -and (Test-Inside $script:Cwd $c.Path)) {
        Add-Finding 'ask' "$who deletes the workspace itself or a folder that contains it"
    }
    elseif (-not (Test-Inside $c.Path $script:Cwd)) {
        Add-Finding 'ask' ("$who writes outside the workspace ({0})" -f $c.Path)
    }
}

function New-Arg([string]$text, [bool]$literal, [bool]$quoted, [bool]$isParam, [string]$paramName, [string]$valueOf) {
    [pscustomobject]@{ Text = $text; IsLiteral = $literal; Quoted = $quoted; IsParam = $isParam; ParamName = $paramName; ValueOf = $valueOf }
}

function Test-InSet([string]$listName, [string]$name) {
    return (@($script:Policy.$listName) -contains $name)
}

# --------------------------------------------------------------------------------------
# Command classification (shared by PowerShell and Bash)
# --------------------------------------------------------------------------------------
function Test-Command([string]$n, $cmdArgs, $redirects) {
    $who = "'$n'"
    $plain = @($cmdArgs | Where-Object { -not $_.IsParam })
    $handled = $false

    # Directory changes: track the base so later relative paths resolve correctly.
    if (Test-InSet 'change_dir' $n) {
        $handled = $true
        if ($n -in @('pop-location', 'popd')) { $script:Base = $script:Cwd }
        elseif ($plain.Count -eq 0) { $script:Base = $script:HomeDir }
        elseif (-not $plain[0].IsLiteral) { $script:BaseKnown = $false; Add-Finding 'ask' 'changes to a directory computed at runtime' }
        else {
            $c = Get-CanonicalPath $plain[0].Text $script:Base
            if (-not $c.Ok) { $script:BaseKnown = $false; Add-Finding 'ask' 'changes to a directory that could not be resolved' }
            else {
                $script:Base = $c.Path
                if (Test-AnyPattern $c.Path $script:Policy.protected_dirs) { $script:F.cdProtected = $true }
            }
        }
        if ($script:BaseKnown -and -not (Test-Inside $script:Base $script:Cwd)) { Add-Finding 'ask' ("changes directory outside the workspace ({0})" -f $script:Base) }
    }

    if (Test-InSet 'exec' $n) {
        $handled = $true; $script:F.exec = $true
        Add-Finding 'ask' "runs code indirectly via $who, which this guard cannot inspect"
    }
    if (Test-InSet 'network' $n) {
        $handled = $true; $script:F.net = $true
        Add-Finding 'ask' "network access via $who"
    }

    $interp = $script:Policy.interpreters.$n
    if ($null -ne $interp) {
        $handled = $true
        $inline = @($cmdArgs | Where-Object { @($interp) -contains $_.Text })
        if ($inline.Count -gt 0) {
            $script:F.exec = $true
            Add-Finding 'ask' "runs inline code with $who"
        }
        elseif ($n -match '^py(thon3?)?$') {
            $all = @($cmdArgs)
            for ($i = 0; $i -lt $all.Count; $i++) {
                if ($all[$i].Text -eq '-m') {
                    $mod = if ($i + 1 -lt $all.Count) { $all[$i + 1].Text } else { '' }
                    if (@($script:Policy.python_safe_modules) -notcontains $mod) { Add-Finding 'ask' "runs python module '$mod', which is not on the allowlist" }
                    break
                }
            }
        }
    }

    $subs = $script:Policy.tool_subcommands.$n
    if ($null -ne $subs) {
        $handled = $true
        $all = @($cmdArgs)
        $sub = $null; $subIdx = -1; $skipNext = $false
        for ($i = 0; $i -lt $all.Count; $i++) {
            $a = $all[$i]
            if ($skipNext) { $skipNext = $false; continue }
            if ($a.IsParam) {
                if ($n -eq 'git' -and ($a.ParamName -ceq 'c' -or $a.ParamName -eq 'config-env' -or $a.ParamName -eq 'exec-path')) {
                    Add-Finding 'ask' 'overrides git configuration inline (can redirect hooks or helpers)'
                    $skipNext = $true
                }
                elseif ($n -eq 'git' -and ($a.ParamName -ceq 'C' -or $a.ParamName -eq 'git-dir' -or $a.ParamName -eq 'work-tree')) { $skipNext = $true }
                continue
            }
            if ($a.ValueOf) { continue }
            $sub = $a.Text; $subIdx = $i; break
        }
        if ($sub -and (@($subs) -notcontains '*')) {
            if (@($subs) -notcontains $sub) { Add-Finding 'ask' "'$n $sub' is not on the allowlist" }
            elseif ($n -eq 'git' -and $sub -eq 'remote') {
                $next = if ($subIdx + 1 -lt $all.Count) { $all[$subIdx + 1].Text } else { $null }
                if ($next -and (@($script:Policy.git_remote_safe) -notcontains $next)) { Add-Finding 'ask' "changes git remotes ('git remote $next')" }
            }
            elseif ($n -eq 'git' -and $sub -eq 'config') {
                $safe = @($all | Where-Object { @($script:Policy.git_config_safe) -contains $_.Text })
                if ($safe.Count -eq 0) { Add-Finding 'ask' 'changes git configuration' }
            }
            elseif (@($script:Policy.install_subcommands) -contains $sub) {
                $pkgs = @($all[($subIdx + 1)..($all.Count)] | Where-Object { $_ -and -not $_.IsParam })
                if ($subIdx + 1 -lt $all.Count -and $pkgs.Count -gt 0) { Add-Finding 'ask' "installs new packages with '$n $sub' (supply-chain risk)" }
            }
        }
    }

    if ($n -eq 'new-object') {
        $handled = $true
        $all = @($cmdArgs)
        if (@($all | Where-Object { $_.IsParam -and $_.ParamName -eq 'comobject' }).Count -gt 0) {
            $script:F.exec = $true; Add-Finding 'ask' 'creates a COM object (can run programs)'
        }
        else {
            $tn = $null
            for ($i = 0; $i -lt $all.Count; $i++) {
                if ($all[$i].IsParam -and $all[$i].ParamName -eq 'typename' -and $i + 1 -lt $all.Count) { $tn = $all[$i + 1].Text; break }
                if ($all[$i].ValueOf -eq 'typename') { $tn = $all[$i].Text; break }
                if (-not $all[$i].IsParam -and -not $all[$i].ValueOf) { $tn = $all[$i].Text; break }
            }
            Test-DotNetType ([string]$tn) 'new'
        }
    }

    if (Test-InSet 'write' $n) {
        $handled = $true; $script:F.write = $true
        $isDelete = Test-InSet 'delete' $n
        $skip = $false
        foreach ($a in @($cmdArgs)) {
            if ($skip) { $skip = $false; continue }
            if ($a.IsParam) {
                if (@($script:Policy.write_value_params) -contains $a.ParamName.ToLowerInvariant()) { $skip = $true }
                continue
            }
            if ($a.ValueOf -and (@($script:Policy.write_value_params) -contains $a.ValueOf)) { continue }
            if (-not $a.IsLiteral) { Add-Finding 'ask' "$who target is computed at runtime and cannot be checked"; continue }
            Test-WriteTarget $a.Text $isDelete $who
        }
    }

    if ($n -eq 'find') {
        if (@($cmdArgs | Where-Object { $_.Text -in @('-exec', '-execdir', '-ok', '-okdir', '-delete') }).Count -gt 0) {
            $script:F.exec = $true; Add-Finding 'ask' "'find' with -exec/-delete runs or deletes per match"
        }
    }

    if (Test-InSet 'safe_read' $n) { $handled = $true }
    if (-not $handled) { Add-Finding 'ask' "$who is not on the command allowlist" }

    foreach ($r in @($redirects)) {
        if ($null -eq $r) { continue }
        $script:F.write = $true
        if (-not $r.IsLiteral) { Add-Finding 'ask' 'output redirection target is computed at runtime'; continue }
        Test-WriteTarget $r.Text $false 'output redirection'
    }
}

function Get-TypeKey($typeName) {
    try {
        $t = $typeName.GetReflectionType()
        if ($t) { return $t.FullName.ToLowerInvariant() }
    } catch { }
    $f = ([string]$typeName.FullName).ToLowerInvariant()
    if ($f -notmatch '^system\.') { $f = 'system.' + $f }
    return $f
}

function Test-DotNetType([string]$tn, [string]$member, $argStrings) {
    $tn = $tn.ToLowerInvariant().Trim()
    if ($tn -and $tn -notmatch '^system\.' -and $tn -notin @($script:Policy.new_object_safe)) { $tn = 'system.' + $tn }
    $ds = $script:Policy.dotnet_static
    if (-not $tn) { Add-Finding 'ask' 'creates an object whose type is computed at runtime'; $script:F.exec = $true; return }
    if (@($ds.exec_types) -contains $tn) { $script:F.exec = $true; Add-Finding 'ask' "uses [$tn]::$member to run or load code"; return }
    foreach ($pfx in @($ds.net_type_prefixes)) {
        if ($tn.StartsWith($pfx)) { $script:F.net = $true; Add-Finding 'ask' "network access via [$tn]"; return }
    }
    if (@($ds.exec_members.$tn) -contains $member) { $script:F.exec = $true; Add-Finding 'ask' "[$tn]::$member (decoding or environment change, common in obfuscated payloads)"; return }
    if (@($ds.sensitive_members.$tn) -contains $member) { $script:F.secret = $true; return }
    if (@($ds.write_types) -contains $tn) {
        if (@($ds.read.$tn) -contains $member) { return }
        $script:F.write = $true
        Add-Finding 'ask' "writes or deletes files via [$tn]::$member, bypassing cmdlet checks"
        foreach ($s in @($argStrings)) { if ($s) { Test-WriteTarget $s ($member -match 'delete') "[$tn]::$member" } }
        return
    }
    if (@($ds.safe) -contains $tn -or @($script:Policy.new_object_safe) -contains $tn) { return }
    Add-Finding 'ask' "unreviewed .NET call [$tn]::$member"
}

# --------------------------------------------------------------------------------------
# PowerShell analysis (AST)
# --------------------------------------------------------------------------------------
function Get-AstArg($el, [string]$valueOf) {
    $L = 'System.Management.Automation.Language'
    if ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        return New-Arg $el.Value $true ($el.StringConstantType -ne 'BareWord') $false '' $valueOf
    }
    if ($el -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
        $lit = $true
        foreach ($ne in $el.NestedExpressions) {
            if (-not ($ne -is [System.Management.Automation.Language.VariableExpressionAst] -and $ne.VariablePath.UserPath -match '^(env:USERPROFILE|HOME|env:HOME)$')) { $lit = $false }
        }
        return New-Arg $el.Value $lit $true $false '' $valueOf
    }
    if ($el -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $vp = $el.VariablePath.UserPath
        if ($vp -match '^(env:USERPROFILE|HOME|env:HOME)$') { return New-Arg ('$' + $vp) $true $false $false '' $valueOf }
        if ($vp -eq 'null') { return New-Arg '$null' $true $false $false '' $valueOf }
        return New-Arg $el.Extent.Text $false $false $false '' $valueOf
    }
    return New-Arg $el.Extent.Text $false $false $false '' $valueOf
}

function Get-AliasTable {
    $t = @{}
    foreach ($a in (Get-Alias)) { $t[$a.Name.ToLowerInvariant()] = ([string]$a.Definition).ToLowerInvariant() }
    return $t
}

function Get-CommandKey([string]$name, [bool]$psAliases) {
    $n = $name
    if ($n -match '[\\/]') { $n = ($n -split '[\\/]')[-1] }
    $n = $n.ToLowerInvariant()
    if ($psAliases -and $script:Aliases.ContainsKey($n)) { $n = $script:Aliases[$n] }
    return ($n -replace '\.(exe|cmd|bat|com)$', '')
}

function Test-PowerShellCommand([string]$cmd) {
    $script:Aliases = Get-AliasTable
    $tokens = $null; $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($cmd, [ref]$tokens, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) {
        Add-Finding 'ask' 'command could not be parsed reliably'
        Test-StringRefs $cmd
        if ($cmd -match [string]$script:Policy.network_words) { $script:F.net = $true }
        $script:F.exec = $true
        return $cmd
    }

    $blank = New-Object System.Collections.ArrayList
    $cmdAsts = $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.CommandAst] }, $true) | Sort-Object { $_.Extent.StartOffset }
    foreach ($c in @($cmdAsts)) {
        $name = $c.GetCommandName()
        if (-not $name) {
            if ($c.CommandElements[0] -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
            $script:F.exec = $true
            Add-Finding 'ask' 'runs a command whose name is computed at runtime'
            continue
        }
        $n = Get-CommandKey $name $true
        $argList = New-Object System.Collections.ArrayList
        $els = @($c.CommandElements)
        for ($i = 1; $i -lt $els.Count; $i++) {
            $el = $els[$i]
            if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
                [void]$argList.Add((New-Arg ('-' + $el.ParameterName) $true $false $true $el.ParameterName ''))
                if ($el.Argument) { [void]$argList.Add((Get-AstArg $el.Argument $el.ParameterName.ToLowerInvariant())) }
                continue
            }
            if ($el -is [System.Management.Automation.Language.ArrayLiteralAst]) {
                foreach ($sub in $el.Elements) { [void]$argList.Add((Get-AstArg $sub '')) }
                continue
            }
            [void]$argList.Add((Get-AstArg $el ''))
        }
        $reds = New-Object System.Collections.ArrayList
        foreach ($rd in $c.Redirections) {
            if ($rd -is [System.Management.Automation.Language.FileRedirectionAst]) { [void]$reds.Add((Get-AstArg $rd.Location '')) }
        }
        Test-Command $n $argList $reds

        # Code view: data arguments of read-only commands (and quoted strings of dev tools)
        # are blanked so legacy regexes do not fire on, e.g., a commit message.
        $isRead = Test-InSet 'safe_read' $n
        $isTool = ($null -ne $script:Policy.tool_subcommands.$n)
        if ($isRead -or $isTool) {
            for ($i = 1; $i -lt $els.Count; $i++) {
                $el = $els[$i]
                $isStr = ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or ($el -is [System.Management.Automation.Language.ExpandableStringExpressionAst])
                if (-not $isStr) { continue }
                if ($isRead -or ($el -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -or ($el.StringConstantType -ne 'BareWord')) {
                    [void]$blank.Add([pscustomobject]@{ Start = $el.Extent.StartOffset; End = $el.Extent.EndOffset })
                }
            }
        }
    }

    # .NET method calls, static and instance.
    $ims = $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)
    foreach ($im in @($ims)) {
        $member = $null
        if ($im.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $member = $im.Member.Value.ToLowerInvariant() }
        if (-not $member) { $script:F.exec = $true; Add-Finding 'ask' 'calls a method whose name is computed at runtime'; continue }
        if ($im.Static -and $im.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) {
            $strs = @()
            foreach ($a in @($im.Arguments)) {
                $ga = Get-AstArg $a ''
                if ($ga.IsLiteral) { $strs += $ga.Text }
            }
            Test-DotNetType (Get-TypeKey $im.Expression.TypeName) $member $strs
        }
        else {
            if (@($script:Policy.instance_net_methods) -contains $member) { $script:F.net = $true; Add-Finding 'ask' "network method .$member()" }
            if (@($script:Policy.instance_exec_methods) -contains $member) { $script:F.exec = $true; Add-Finding 'ask' "invokes code via .$member()" }
        }
    }

    # Every string literal in the command is scanned for sensitive references.
    $strAsts = $ast.FindAll({ param($x) ($x -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or ($x -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) }, $true)
    foreach ($s in @($strAsts)) { Test-StringRefs $s.Value }
    $vars = $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)
    foreach ($v in @($vars)) { if ($v.VariablePath.UserPath -match '^env:') { Test-StringRefs ('$' + $v.VariablePath.UserPath) } }

    $view = $cmd
    $last = [int]::MaxValue
    foreach ($sp in @($blank | Sort-Object Start -Descending)) {
        if ($sp.End -le $last) {
            $view = $view.Substring(0, $sp.Start) + "''" + $view.Substring($sp.End)
            $last = $sp.Start
        }
    }
    return $view
}

# --------------------------------------------------------------------------------------
# Bash analysis (quote-aware tokenizer)
# --------------------------------------------------------------------------------------
function New-PosixSegment {
    [pscustomobject]@{ Words = New-Object System.Collections.ArrayList; Redirects = New-Object System.Collections.ArrayList; Inputs = New-Object System.Collections.ArrayList; Op = '' }
}

function Add-PosixWord($L) {
    if ($L.inWord -or $L.sb.Length -gt 0) {
        $text = $L.sb.ToString()
        $lit = $true
        if ($L.dyn) { $lit = (($text -replace '(?i)\$\{?HOME\}?(?![\w])', '') -notmatch '\$') }
        $isParam = (-not $L.quoted) -and $text.StartsWith('-') -and $text.Length -gt 1
        $pn = if ($isParam) { $text.TrimStart('-') } else { '' }
        $w = New-Arg $text $lit $L.quoted $isParam $pn ''
        if ($L.pending -eq 'out') { $w.IsParam = $false; [void]$L.seg.Redirects.Add($w) }
        elseif ($L.pending -eq 'in') { $w.IsParam = $false; [void]$L.seg.Inputs.Add($w) }
        else { [void]$L.seg.Words.Add($w) }
        $L.pending = $null
    }
    [void]$L.sb.Clear(); $L.inWord = $false; $L.quoted = $false; $L.dyn = $false
}

function Close-PosixSegment($L, [string]$op) {
    if ($L.seg.Words.Count -gt 0 -or $L.seg.Redirects.Count -gt 0 -or $L.seg.Inputs.Count -gt 0) {
        $L.seg.Op = $op
        [void]$L.res.Segments.Add($L.seg)
    }
    $L.seg = New-PosixSegment
}

function Split-PosixCommand([string]$s) {
    $L = @{
        res = [pscustomobject]@{ Segments = New-Object System.Collections.ArrayList; Opaque = $false; Bad = $false }
        seg = (New-PosixSegment); sb = (New-Object System.Text.StringBuilder)
        inWord = $false; quoted = $false; dyn = $false; pending = $null
    }
    $state = 'n'; $i = 0; $len = $s.Length
    while ($i -lt $len) {
        $ch = $s[$i]
        $next = if ($i + 1 -lt $len) { $s[$i + 1] } else { [char]0 }
        if ($state -eq 's') {
            if ($ch -eq "'") { $state = 'n' } else { [void]$L.sb.Append($ch) }
            $i++; continue
        }
        if ($state -eq 'd') {
            if ($ch -eq '"') { $state = 'n'; $i++; continue }
            # Inside double quotes Bash only treats \ as an escape before $ ` " \ or newline.
            if ($ch -eq '\' -and $i + 1 -lt $len -and ('$`"\' + "`n").IndexOf($next) -ge 0) { [void]$L.sb.Append($next); $i += 2; continue }
            if ($ch -eq '`' -or ($ch -eq '$' -and $next -eq '(')) { $L.res.Opaque = $true }
            if ($ch -eq '$') { $L.dyn = $true }
            [void]$L.sb.Append($ch); $i++; continue
        }
        if ($ch -eq "'") { $state = 's'; $L.inWord = $true; $L.quoted = $true; $i++; continue }
        if ($ch -eq '"') { $state = 'd'; $L.inWord = $true; $L.quoted = $true; $i++; continue }
        if ($ch -eq '\') { if ($i + 1 -lt $len) { [void]$L.sb.Append($next) }; $L.inWord = $true; $i += 2; continue }
        if ($ch -eq ' ' -or $ch -eq "`t" -or $ch -eq "`r") { Add-PosixWord $L; $i++; continue }
        if ($ch -eq '#' -and -not $L.inWord) { while ($i -lt $len -and $s[$i] -ne "`n") { $i++ }; continue }
        if ($ch -eq '`' -or ($ch -eq '$' -and $next -eq '(')) { $L.res.Opaque = $true }
        if ("`n;&|()".IndexOf($ch) -ge 0) {
            Add-PosixWord $L
            $op = [string]$ch
            if ($next -eq $ch -or ($ch -eq '|' -and $next -eq '&')) { $op += $next; $i++ }
            Close-PosixSegment $L $op
            $i++; continue
        }
        if ($ch -eq '>' -or $ch -eq '<') {
            if ($next -eq '(') { $L.res.Opaque = $true }
            if ($L.inWord -and -not $L.quoted -and $L.sb.ToString() -match '^\d+$') { [void]$L.sb.Clear(); $L.inWord = $false } else { Add-PosixWord $L }
            if ($ch -eq '<' -and $next -eq '<') { $L.res.Opaque = $true; $i += 2; continue }
            $i++
            if ($ch -eq '>' -and $i -lt $len -and ($s[$i] -eq '>' -or $s[$i] -eq '|')) { $i++ }
            if ($i -lt $len -and $s[$i] -eq '&') {
                $i++
                while ($i -lt $len -and ([string]$s[$i]) -match '[\d-]') { $i++ }
                continue
            }
            $L.pending = if ($ch -eq '>') { 'out' } else { 'in' }
            continue
        }
        if ($ch -eq '$') { $L.dyn = $true }
        [void]$L.sb.Append($ch); $L.inWord = $true; $i++
    }
    Add-PosixWord $L
    Close-PosixSegment $L ''
    if ($state -ne 'n') { $L.res.Bad = $true }
    return $L.res
}

function Test-BashCommand([string]$cmd) {
    # A quoted heredoc fed to cat inside $( ) is pure data (no expansion inside), which is
    # how agents usually pass commit messages. Replace it with an empty string first.
    $cmd = [regex]::Replace($cmd, '\$\(\s*cat\s+<<-?\s*([''"])(\w+)\1[ \t]*\r?\n[\s\S]*?\r?\n\s*\2\s*\)', "''")
    $parsed = Split-PosixCommand $cmd
    if ($parsed.Bad -or $parsed.Opaque) {
        Add-Finding 'ask' 'contains command substitution, a heredoc or unbalanced quotes that cannot be checked'
        $script:F.exec = $true
        Test-StringRefs $cmd
        if ($cmd -match [string]$script:Policy.network_words) { $script:F.net = $true }
    }
    $view = New-Object 'System.Collections.Generic.List[string]'
    foreach ($seg in $parsed.Segments) {
        $words = @($seg.Words)
        $k = 0
        while ($k -lt $words.Count -and -not $words[$k].Quoted -and $words[$k].Text -match '^[A-Za-z_][A-Za-z0-9_]*=') { $k++ }
        foreach ($w in @($seg.Words) + @($seg.Redirects) + @($seg.Inputs)) { Test-StringRefs $w.Text }
        if ($k -ge $words.Count) {
            foreach ($r in @($seg.Redirects)) { $script:F.write = $true; Test-WriteTarget $r.Text $false 'output redirection' }
            continue
        }
        $nameWord = $words[$k]
        if (-not $nameWord.IsLiteral) { $script:F.exec = $true; Add-Finding 'ask' 'runs a command whose name is computed at runtime'; continue }
        $n = Get-CommandKey $nameWord.Text $false
        $rest = if ($k + 1 -lt $words.Count) { $words[($k + 1)..($words.Count - 1)] } else { @() }
        Test-Command $n $rest @($seg.Redirects)

        $isRead = Test-InSet 'safe_read' $n
        $isTool = ($null -ne $script:Policy.tool_subcommands.$n) -or ($null -ne $script:Policy.interpreters.$n)
        $parts = New-Object 'System.Collections.Generic.List[string]'
        $parts.Add($nameWord.Text)
        foreach ($w in @($rest)) {
            if ($isRead) { continue }
            if ($isTool -and $w.Quoted) { $parts.Add("''") } else { $parts.Add($w.Text) }
        }
        foreach ($r in @($seg.Redirects)) { $parts.Add('> ' + $r.Text) }
        $view.Add((($parts -join ' ') + ' ' + $seg.Op))
    }
    return ($view -join ' ')
}

# --------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------
try {
    $ti = $payload.tool_input

    if ($Section -eq 'secrets' -or $Section -eq 'any') {
        $subject = ''; $label = ''
        if ($Section -eq 'secrets') {
            $parts = @()
            foreach ($f in 'content', 'new_string', 'new_source') { if ($ti -and $ti.$f) { $parts += [string]$ti.$f } }
            $subject = $parts -join "`n"
            # Never echo the matched secret back into the transcript - name the file only.
            $label = if ($ti -and $ti.file_path) { [string]$ti.file_path } else { 'the written content' }
        }
        else {
            $name = if ($payload.tool_name) { [string]$payload.tool_name } else { '' }
            $argJson = ''
            if ($ti) { $argJson = ($ti | ConvertTo-Json -Compress -Depth 6) }
            $subject = ("{0} {1}" -f $name, $argJson).Trim()
            $label = $name
        }
        if ([string]::IsNullOrWhiteSpace($subject)) { exit 0 }
        $shown = $label
        if ($shown.Length -gt 160) { $shown = $shown.Substring(0, 160) + '...' }
        foreach ($r in $sectionRules.deny) {
            if (Test-Rule $r $subject) { Respond 'deny' ("Blocked by security guardrail: {0}. [{1}] Claude cannot edit the guard scripts - do this yourself if it is genuinely intended." -f $r.m, $shown) }
        }
        foreach ($r in $sectionRules.ask) {
            if (Test-Rule $r $subject) {
                if ($Section -eq 'secrets') {
                    Respond 'ask' ("Security guardrail: this write looks like it contains a real secret ({0}) in {1}. Secrets belong in an environment variable or secret manager, not in source." -f $r.m, $shown)
                }
                Respond 'ask' ("Security guardrail wants confirmation: {0}. [{1}]" -f $r.m, $shown)
            }
        }
        exit 0
    }

    if ($Section -eq 'paths') {
        $raw = if ($ti -and $ti.file_path) { [string]$ti.file_path } else { '' }
        if ([string]::IsNullOrWhiteSpace($raw)) { exit 0 }
        $shown = $raw
        $c = Get-CanonicalPath $raw $script:Cwd
        Invoke-RegexRules $sectionRules ($raw -replace '/', '\')
        if ($c.Ok) {
            Invoke-RegexRules $sectionRules $c.Path
            if ($c.ShortName) {
                if (Test-AnyPattern $c.Path $script:Policy.protected_dirs) { Add-Finding 'deny' 'an unverifiable 8.3 short name inside a protected folder' }
                else { Add-Finding 'ask' 'an 8.3 short name that could not be verified' }
            }
            if ($c.Ads) { Add-Finding 'ask' 'an NTFS alternate data stream' }
        }
        else { Add-Finding 'ask' 'a path that could not be normalized' }
    }
    else {
        # shell
        $cmd = if ($ti -and $ti.command) { [string]$ti.command } else { '' }
        if ([string]::IsNullOrWhiteSpace($cmd)) { exit 0 }
        if ($cmd.Length -gt $script:MaxCommandLength) {
            Respond 'ask' ("Security guardrail wants confirmation: command is {0} characters, longer than the {1} this guard analyzes." -f $cmd.Length, $script:MaxCommandLength)
        }
        $shown = ($cmd -replace '\s+', ' ').Trim()
        $isBash = ([string]$payload.tool_name) -eq 'Bash'
        $view = if ($isBash) { Test-BashCommand $cmd } else { Test-PowerShellCommand $cmd }

        $F = $script:F
        if ($F.cred) { Add-Finding 'deny' 'references a credential store (SSH/cloud keys, browser passwords, agent or OS credentials)' }
        if ($F.secret -and ($F.net -or $F.exec)) { Add-Finding 'deny' 'combines a secret or environment file with network access or code execution (exfiltration pattern)' }
        elseif ($F.secret) { Add-Finding 'ask' 'reads an environment or secret file' }
        if ($F.net -and $F.exec) { Add-Finding 'deny' 'combines network access with code execution (download-and-run pattern)' }
        if ($F.protected -and ($F.write -or $F.exec)) { Add-Finding 'deny' 'modifies a protected location (guardrail config, git hooks, shell startup) through an indirect route' }
        if ($F.cdProtected -and ($F.write -or $F.exec)) { Add-Finding 'deny' 'changes into a protected folder and then writes or runs code there' }

        Invoke-RegexRules $sectionRules (($view -replace '\s+', ' ').Trim())
    }

    if ($shown.Length -gt 160) { $shown = $shown.Substring(0, 160) + '...' }
    if ($script:Decision -eq 'allow') { exit 0 }
    $top = @($script:Reasons | Where-Object { $_.Level -eq $script:Decision } | ForEach-Object { $_.Why } | Select-Object -Unique -First 3) -join '; '
    if ($script:Decision -eq 'deny') {
        Respond 'deny' ("Blocked by security guardrail: {0}. [{1}] Claude cannot edit the guard scripts - do this yourself if it is genuinely intended." -f $top, $shown)
    }
    Respond 'ask' ("Security guardrail wants confirmation: {0}. [{1}]" -f $top, $shown)
}
catch {
    Respond 'deny' ("Security guardrail errored while evaluating, so the call was DENIED (fail-closed): {0}" -f $_.Exception.Message)
}

exit 0
