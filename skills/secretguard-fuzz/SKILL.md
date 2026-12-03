---
name: secretguard-fuzz
description: Test whether secretguard's secret-blocking hooks can be tricked. Use when the user asks to fuzz, test, verify or audit secretguard, or after changing its rules.
---

Run the fuzzer and report the result in plain language:

```bash
sh "${CLAUDE_PLUGIN_ROOT:-${PLUGIN_ROOT}}/scripts/run.sh" --selftest
python3 "${CLAUDE_PLUGIN_ROOT:-${PLUGIN_ROOT}}/scripts/fuzz.py" -v
```

- Summarise the result in one or two sentences: how many attacks were blocked, and whether there were any bypasses, false positives or errors.
- Any `BYPASS`, `FALSE POSITIVE` or `GUARD ERROR` is a real problem: show which disguise got through and propose a fix in `scripts/guard.py` (`variants()` is where de-obfuscation lives).
- If the first command says "built-in checks only", gitleaks is not installed yet. Suggest running it with `--setup` (it downloads a pinned, checksum-verified gitleaks).
