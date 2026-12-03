"""Validates hook data files: JSON parses and every regex compiles.

Usage: python -I check_rules.py <folder containing hooks/>
"""
import json
from pathlib import Path
import re
import sys

root = Path(sys.argv[1]) / "hooks"
rules = json.loads((root / "rules.json").read_text(encoding="utf-8"))
count = 0
for section in ("shell", "paths", "any", "secrets"):
    for kind in ("deny", "ask"):
        for rule in rules[section].get(kind, []):
            for key in ("p", "skip"):
                if key in rule:
                    re.compile(rule[key].replace("(?i)", "").replace("(?im)", "(?m)"))
                    count += 1
policy = json.loads((root / "shell-policy.json").read_text(encoding="utf-8"))
for key in ("credential_refs", "secret_file_refs", "protected_refs", "protected_dirs"):
    for p in policy[key]:
        re.compile(p)
        count += 1
print(f"hook data OK: {count} patterns compile")
