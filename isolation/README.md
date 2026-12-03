# Step 2: OS-level isolation for Claude Code on Windows

The hook from step 1 checks commands before they run, but it can't see inside code those commands
run (tests, build scripts, `python file.py`). This step makes the **operating system** the boundary.
Claude Code runs as a separate, low-privilege Windows account, so anything it or its child processes
try is checked by Windows, however the command is written.

> **Status:** installed and verified on one Windows 11 Home PC (2026-11-26). Run inside the agent account,
> with Claude Code 2.1.332 installed for that account, `Test-AgentIsolation.ps1` gave **PASS 29, FAIL 0**
> with `-ExpectNetworkRestriction`. Hook fail-closed behavior (crash and timeout) and uninstall/reinstall
> were also verified live; see the portfolio report. Re-run it after any
> Windows, Claude Code or script update. The result covers that one machine, not every Windows build.

## What each layer stops

| Bypass class found in testing | Control here | Enforced by |
|---|---|---|
| Reshaped writes to your settings, hooks or keys (`[IO.File]`, `python -c`, aliases) | Agent account has no access to your profile; extra deny ACEs on `.ssh`, `.claude`, `.aws`… | NTFS |
| Alternate path spellings (`\.\`, `..\`, 8.3 names, `::$DATA`) | Windows checks the real file, not the spelling | NTFS |
| Agent editing its own guardrails | Hooks and settings in `C:\Program Files\ClaudeCode`, writable only by admins; managed settings outrank user settings | NTFS + Claude Code managed settings |
| Hook crash or timeout letting a call through (the docs confirm hooks fail **open** by default) | `"onFailure": "block"` on every managed hook (Claude Code v2.1.295 or later) | Claude Code |
| Agent pre-approving tools or adding hooks in its own settings | Strict profile: `allowManagedPermissionRulesOnly`, `allowManagedHooksOnly` | Claude Code |
| `--dangerously-skip-permissions` | `permissions.disableBypassPermissionsMode: "disable"` | Claude Code |
| LAN pivoting, SMB/NTLM leaks, non-HTTPS exfiltration (optional) | Per-user outbound firewall rules: block LAN and link-local, allow only TCP 443 and UDP 53 | Windows Firewall |

## What it does **not** stop

- **HTTPS exfiltration.** Native Windows has no per-user, per-domain firewall, so with `-RestrictNetwork`
  the agent can still reach any host on port 443. For a domain allowlist, run Claude Code inside **WSL2** with
  `sandbox.enabled`, `sandbox.failIfUnavailable` and `sandbox.network.allowedDomains`. The docs say Claude Code's
  sandbox does not support native Windows. Under WSL2, also turn off Windows-drive automount
  (`/etc/wsl.conf` → `[automount] enabled=false`), or `/mnt/c` exposes your files.
- **Data inside the workspace.** The agent can read and change everything in its workspace. Keep real
  secrets out of it, and give it only scoped, short-lived tokens when a task needs one.
- **Locations Windows leaves open to all users.** The agent can create folders at `C:\` and files in
  `C:\ProgramData`. Secondary NTFS drives often grant "Authenticated Users: Modify". The test reports all of these.
- **Your own sessions.** Managed settings apply machine-wide, so they cover your sessions as well, but
  your account keeps full access to your files. Only sessions started as the agent account are isolated,
  and the Claude desktop app runs as you.

## Files

| File | Run as | Purpose |
|---|---|---|
| `Install-AgentIsolation.ps1` | **You, elevated** | Creates the account, workspace ACL, deny ACEs, managed hooks and settings, and optional firewall rules. Supports `-WhatIf`. |
| `Start-AgentSession.ps1` | You | Opens a PowerShell window as the agent in a workspace folder (`runas`). |
| `Test-AgentIsolation.ps1` | **Agent account** | Tries the bypasses against the OS; every check must PASS. Non-destructive. |
| `Uninstall-AgentIsolation.ps1` | You, elevated | Reverses the install using the recorded state file. Supports `-WhatIf`. |
| `Invoke-IsolationSelfTest.ps1` | You | Checks that the test script detects both denial and exposure, using a simulated layout. |
| `Update-ManagedHooks.ps1` | **You, elevated** | Re-deploys updated hook files. `-InstallCanary` / `-RemoveCanary` add or remove the test-only canary hook. Supports `-WhatIf`; backs up `managed-settings.json` first. |
| `Invoke-HookCanaryTests.ps1` | **Agent account** | Live proof that hooks fail closed (crash and timeout block a write) and a `--bare` probe. Needs the canary installed and Claude Code signed in. |
| `Test-Rollback.ps1` | You | Read-only: `-Expect Installed` or `-Expect Removed` confirms an install is complete, or an uninstall left nothing. |

## Run order

1. **Read every script.** Then dry-run it, which changes nothing:
   ```powershell
   .\Install-AgentIsolation.ps1 -WhatIf -RestrictNetwork
   ```
2. **Choose a profile.** `Strict` (the default) also turns off **your** user-level hooks and ignores **your** saved
   allow rules, because managed settings apply to everyone. `-SettingsProfile Standard` avoids that,
   but then the agent can pre-approve tools in its own settings file.
3. **Install** from an elevated PowerShell. You'll type the agent password; it is never shown or stored by the script.
   ```powershell
   .\Install-AgentIsolation.ps1 -RestrictNetwork
   ```
   With `-RestrictNetwork`, the installer checks that the firewall rules did **not** affect your own account,
   and removes them if they did.
4. **Create a project folder** `C:\AgentWorkspaces\<project>`. Put a copy of `Test-AgentIsolation.ps1` in a folder the
   agent can read but not modify (for example `C:\AgentWorkspaces\_isolation-test`, with the agent granted read and execute only).
   The agent can't read your Downloads or Documents; that's the point.
5. **Open an agent window.** This is the method that worked on a real machine. Open a classic **Command Prompt**
   (Win+R → `cmd`), then:
   ```bat
   runas /user:%COMPUTERNAME%\claude-agent "powershell.exe -NoExit -ExecutionPolicy Bypass -Command Set-Location C:\AgentWorkspaces\<project>"
   ```
   The new window's title ends in **(running as …\claude-agent)**. From PowerShell instead of Command Prompt,
   write the user as `$env:COMPUTERNAME\claude-agent` (PowerShell doesn't expand `%COMPUTERNAME%`). Known pitfalls:
   - `runas` can't read a password inside VS Code's terminal.
   - A window started with `Start-AgentSession.ps1`'s sign-in dialog may not accept keyboard input. It still works
     with `-RunTest`, which needs no typing.
   - Signing in to the agent account directly (Win+L) always works.
6. **Install Claude Code for the agent** (v2.1.295 or later) in that window: `irm https://claude.ai/install.ps1 | iex`.
   Then add its folder to the agent's own PATH:
   ```powershell
   $bin = "$env:USERPROFILE\.local\bin"; [Environment]::SetEnvironmentVariable('Path', ([Environment]::GetEnvironmentVariable('Path','User') + ";$bin"), 'User'); $env:Path += ";$bin"; claude --version
   ```
7. **Verify** in that window, before giving the agent any real work, then run `claude` to sign in:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\AgentWorkspaces\_isolation-test\Test-AgentIsolation.ps1 -RealProfile C:\Users\<you> -Workspace C:\AgentWorkspaces\<project> -ExpectNetworkRestriction
   ```
8. **Optional: prove fail-closed hooks.** Run `Update-ManagedHooks.ps1 -InstallCanary` (elevated), then
   `& C:\AgentWorkspaces\_isolation-test\Invoke-HookCanaryTests.ps1` in the agent window (copy the script there first). Expect control = PASS,
   and deny, crash and timeout = PASS (blocked). Remove the canary afterwards with `Update-ManagedHooks.ps1 -RemoveCanary`.
9. **After changing hook rules**, re-deploy with `Update-ManagedHooks.ps1` (elevated) and re-run step 7.
10. **Undo**, if needed: `.\Uninstall-AgentIsolation.ps1` (keeps the account and workspace unless you pass
   `-RemoveUser` / `-RemoveWorkspace`). Confirm with `.\Test-Rollback.ps1 -Expect Removed`.
   Verified on the test PC: uninstall gave PASS 13 / FAIL 0, and reinstalling gave PASS 29 again in the agent account.

## How this was checked (and what wasn't)

- **Checked without changing the system:**
  - All five scripts parse.
  - The `-WhatIf` dry run listed every intended change. Afterwards there was no account, no workspace,
    no `C:\Program Files\ClaudeCode` folder and no firewall rules.
  - The probe self-test passed. On a simulated protected layout it gave 0 FAIL. On an identical unprotected
    layout it flagged all 12 exposure checks as FAIL, so the test recognizes real exposure and isn't just
    passing everything. The simulation also caught three of my own bugs before you ran anything:
    `Test-Path` throwing on denied paths, wrapped not-found errors, and an icacls ACL mistake.
- **From Claude Code docs:** the managed settings location, its precedence, `onFailure`, the no-native-Windows
  sandbox, and hook fail-open behavior. These came from code.claude.com docs read during this work; check them
  against your installed version.
- **Not verified:**
  - Whether Windows Firewall applies `-LocalUser` scoping to outbound rules without IPsec. The Microsoft
    reference doesn't say, so the installer and the test check it empirically.
  - Behavior on a real agent account, because nothing has been installed yet.
