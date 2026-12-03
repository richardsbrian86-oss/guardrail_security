# Guardrail backend for Windows

First working backend: strict JSON requests, bounded file operations, Windows
handle checks, atomic writes and metadata-only audit. Python 3.12+; standard library
only. No external package installation is required.

The backend is a tested development component, not an installed Codex/Claude
interceptor. Alongside it, this repository now contains a hardened Claude Code hook
and a Windows agent-isolation setup that runs Claude Code as a separate, low-privilege
account. That setup was installed and verified on one Windows 11 Home PC; see
docs/VALIDATION-REPORT.md for every result and its limits, and docs/SECURITY-BOUNDARY.md
for assumptions and remaining work.

## What was validated (2026-11)

| Layer | Result |
|---|---|
| Backend build gate | 31/31 tests pass on Windows, none skipped |
| Backend, 81 agent-style requests | All capability-escalation and path-escape attempts denied; 4 secret-shape bypasses and a parallel-agent reliability issue documented |
| Original regex hook | 23 of 89 agent-style attacks got through; MCP rules never matched UUID-named connectors; the password rule could never fire |
| Hardened hook (`hardened/hooks`) | Parser-based allowlist: holdout set 24/30 pass vs 14/30 for the original, 0 false positives |
| Agent isolation (`isolation/`) | Run as the agent account: **29 pass, 0 fail**. No access to the owner's profile, keys, Claude settings, the managed guardrail, or system locations; LAN and non-HTTPS traffic blocked |
| Hook failure handling | Verified live: a crashing or timed-out hook **blocks** the call (`onFailure: block`); without it, Claude Code lets the call proceed |
| Uninstall / reinstall | Uninstall leaves nothing behind (13/13 checks); reinstall returns to 29/29 |

Still open: HTTPS to arbitrary hosts, anything inside the agent's own workspace, Windows'
world-writable defaults such as `C:\ProgramData`, and whether managed hooks run under
`claude --bare` when an API key is present.

## Agent isolation quick start (Windows)

Read `isolation/README.md` first. In short: dry-run, then install from an elevated PowerShell,
open an agent window, and run the isolation test inside it.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\isolation\Install-AgentIsolation.ps1 -WhatIf -RestrictNetwork
powershell -NoProfile -ExecutionPolicy Bypass -File .\isolation\Install-AgentIsolation.ps1 -RestrictNetwork
```

The install is machine-wide (managed settings apply to every account) and reversible with
`isolation/Uninstall-AgentIsolation.ps1`; `isolation/Test-Rollback.ps1` confirms the result.

## Build gate

From this directory, using a trusted Python interpreter:

```powershell
python -I verify.py
```

The gate requires Windows, parses backend source and runs the complete regression
suite. It fails when tests fail, required tests disappear, or tests are skipped.
Run after every backend change. Protected CI/release permissions are still needed
to make invocation mandatory outside this development workflow.

## Operator setup

Provision an empty local workspace and a separate state directory. The workspace
must not overlap this repository or state; keep policy outside the workspace.
Parents of requested files must already exist. Copy policy.example.json to an
operator-controlled location and set absolute paths. In deployment, keep runtime,
code, policy and audit state outside agent write access.

One process reads one JSON request from stdin and returns one JSON response:

```powershell
'{"version":1,"operation":"create_text","path":"note.txt","content":"hello"}' |
    python -I backend/run.py --policy C:\GuardrailConfig\policy.json
```

Read request:

```json
{"version":1,"operation":"read_text","path":"note.txt"}
```

Replacement uses the sha256 returned by the read:

```json
{"version":1,"operation":"replace_text","path":"note.txt","expected_sha256":"<64 lowercase hex characters returned by read_text>","content":"updated"}
```

Exit 0 means success; exit 2 means denial or an unavailable prerequisite. Unknown
operations and extra fields such as approved, command and policy are rejected.
There is no model self-approval route. The caller should bound process lifetime;
the one-request CLI waits for EOF and is not a multi-user server.

If the reason is audit_or_lock_unavailable_outcome_unknown, check the target before
retrying. A write may have succeeded before completion logging failed.

## Layout

- backend/run.py: local one-request CLI, no network listener.
- backend/guardrails/core.py: schema, paths, content checks, file operations, audit.
- backend/guardrails/windows.py: Windows handles.
- tests/test_backend.py: integration and failure-mode tests.
- verify.py: local build gate.
- docs/SECURITY-BOUNDARY.md: coverage, deployment assumptions, remaining gaps.
- docs/HANDS_ON_TESTING.md: author-observed testing evidence and verification limits.
- docs/VALIDATION-REPORT.md: full validation report (method, results, limits).
- hooks/ and claude/: preserved source snapshot, not loaded by this backend.
- fixed-hooks/: minimal bug fixes to the original guard, for comparison.
- hardened/hooks/: parser-based allowlist guard, its policy data, and a test-only canary hook.
- isolation/: install, uninstall, session, test and rollback scripts for the agent account.
- harness/: agent-style test suites and self-tests for the hooks, backend and isolation scripts.
- results/: raw results behind every number in the validation report.

The imported regex policy is not an authorization source for the new backend.
