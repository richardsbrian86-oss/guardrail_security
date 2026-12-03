# Guardrail development

This file is development guidance, not a security boundary.

- Keep the imported hooks/ and claude/ snapshots unchanged for comparison.
- Use the backend's structured operations; do not add arbitrary shell execution.
- Any new capability needs an explicit schema, denial cases and a documented trust boundary.
- Run `python -I verify.py` after backend changes; a skipped Windows test is not a pass.
- Never log caller-supplied text, paths or secret values in the backend audit trail.
- Keep workspace, policy, runtime and audit ownership assumptions explicit.
- Update docs/SECURITY-BOUNDARY.md when enforcement or its assumptions change.
- Do not describe this development CLI as active OS or Codex enforcement.
- After changing anything in hardened/hooks/, run `python -I harness\check_rules.py hardened`,
  the tuned suite and the holdout suite; report the holdout numbers, not only the tuned ones.
- Do not tune hook rules against harness/hook_holdout_eval.py; add new cases to the tuned suite instead.
- isolation/ scripts change accounts, ACLs, managed settings and firewall rules: keep every
  change behind ShouldProcess (-WhatIf), record it in the state file, and keep Uninstall and
  Test-Rollback in step with Install.
- Target Windows PowerShell 5.1: no `??`/ternary, no `@()` around empty generic lists, no
  embedded double quotes in arguments to native programs, no $PSScriptRoot in param defaults.
- Never commit machine-specific evidence: local user names, absolute profile paths, real
  connector IDs, settings snapshots or screenshots.
