---
name: secretguard-fuzz
description: Test whether secretguard's secret-blocking hooks can be tricked. Use when the user asks to fuzz, test, verify or audit secretguard, or after changing its rules.
---

Run the fuzzer and report the result in plain language:

```bash
python3 "${CLAUDE_PLUGIN_ROOT:-${PLUGIN_ROOT}}/scripts/fuzz.py" -v
```

- `BYPASSES` are real failures: show which disguise got through and propose a rule fix in `scripts/guard.py` (`variants()` is where de-obfuscation lives).
- `known-limit misses` (variable-splitting, rot13, globbing) are expected: text scanning cannot undo runtime assembly. Mention them once, do not treat them as failures.
- Any `FALSE POSITIVE` or `GUARD ERROR` also needs fixing.
- Also run `python3 .../guard.py --selftest`; if it says regex-only, tell the user to install gitleaks.
