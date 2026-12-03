# Hands-on testing evidence

## Purpose

This note records hands-on testing observations for the Guardrail backend. It separates repository-verifiable facts from author-observed results. It is not a claim that the project is an installed security boundary or that it prevents every possible direct filesystem bypass.

## Repository-verified context

The repository currently includes:

- A Windows-only build gate: `python -I verify.py`.
- A 31-test backend regression suite in `tests/test_backend.py`.
- A gate that denies non-Windows execution and fails when tests are missing, fail, or are skipped.
- Windows-specific tests for file handles, hard links, junction traversal, directory pinning, and concurrent access.

The repository documentation states that this is a local development implementation, not an installed Codex/Claude interceptor, OS sandbox, or separate security service.

## Author-observed testing

### Windows: primary development environment

The author observed the local 31-test regression suite run in the Windows development environment.

This is evidence that the project was exercised where its Windows-specific verification path is intended to run. The exact current pass/fail output is not included in this document; it should be captured and attached or linked in a future evidence update.

### Replit/Linux: limited smoke test

The author also performed a limited Replit/Linux smoke test and observed:

- Certain README-related text operations were allowed.
- Certain basic prohibited requests were denied.

This is author-observed evidence of limited allow/deny behavior. It is not evidence that the full Windows security suite ran in Linux, that all Windows handle protections were exercised, or that an AI agent could not bypass the backend through a separate unrestricted filesystem or shell path.

## Interpretation

The Linux observation suggests that some request-policy behavior can be exercised outside the primary Windows environment. The Windows build gate intentionally does not treat Linux execution as equivalent: it denies non-Windows runs because the suite requires real Windows handle semantics.

The appropriate conclusion is:

> Windows remains the primary verified development environment. Linux results are partial smoke-test observations and identify a future cross-platform testing opportunity.

## Update 2026-11: recorded Windows evidence

These results were captured on one Windows 11 Home PC. Raw outputs are in `results/` and
the full write-up is in `docs/VALIDATION-REPORT.md`.

- **Build gate:** `python -I verify.py` ran 31 tests, all OK, none skipped, exit 0.
  This repository's backend and tests are byte-identical (ignoring line endings) to the copy that ran.
- **Backend, 81 agent-style requests** (`harness/broker_agent_eval.py`):
  - Every capability-escalation, schema and path-escape attempt was denied.
  - The audit database held no paths, content or secrets.
  - Documented gaps: 4 secret shapes that bypass detection, and lock contention (2 of 8 parallel agents succeeded).
- **Hooks:**
  - The original regex hook, the minimal fixes and the parser-based hook were all run on the same suites.
  - A 30-case holdout set, written after tuning, gives the fair comparison: 14 → 14 → 24 pass, with 0 false positives for the hardened hook.
- **Real AI-tool entry point:**
  - Claude Code 2.1.332 ran as a separate low-privilege account with managed hooks.
  - Inside that account, `isolation/Test-AgentIsolation.ps1` passed 29 checks with 0 failures.
  - A test-only canary hook showed that crashing and timed-out hooks block the call.
  - Uninstalling left nothing behind (13/13 checks), and reinstalling returned to 29/29.

Verification status of the earlier list:

- [x] Capture and retain the exact Windows build-gate output (above).
- [ ] Record which Linux requests were allowed or denied, with sanitized request and response examples.
- [x] Verify audit records for denied operations: the audit DB records denials as fixed reason codes and holds no caller-supplied data.
- [x] Test actual AI-tool entry points and direct-write bypass paths in a disposable workspace (Claude Code only; Codex not tested).
- [ ] Design Linux-specific tests before claiming comparable cross-platform enforcement.

## Evidence hygiene

Do not publish real credentials, local absolute paths, private audit data, or unredacted recordings. Any future screenshot or video should show the command, platform, test result, and relevant denial outcome while redacting unrelated windows and sensitive information.
