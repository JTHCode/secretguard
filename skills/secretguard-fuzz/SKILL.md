---
name: secretguard-fuzz
description: Test whether secretguard's secret-blocking hooks can be tricked. Use when the user asks to fuzz, test, verify or audit secretguard, or after changing its rules.
---

Use the installed plugin's root for its scripts and its persistent data directory for Gitleaks. Preserve an existing `CLAUDE_PLUGIN_DATA` or `PLUGIN_DATA` value. If neither is set, resolve the data directory for the active host and set its variable in the shell used for both commands.

- **Claude Code** uses `CLAUDE_PLUGIN_DATA`. If Claude Code substituted `${CLAUDE_PLUGIN_DATA}` and `${CLAUDE_PLUGIN_ROOT}` when loading this skill, use those resolved paths. Otherwise, find the plugin's data directory under `~/.claude/plugins/data/` or `$CLAUDE_CONFIG_DIR/plugins/data/` if configured. The directory name comes from the installed plugin ID with punctuation other than `-` and `_` replaced by `-`.
- **Codex** uses `PLUGIN_DATA`. Look under `~/.codex/plugins/data/` or the configured Codex home. For `secretguard@secretguard-local` on Windows, the default is `%USERPROFILE%\.codex\plugins\data\secretguard-secretguard-local`. In PowerShell, set `$env:PLUGIN_DATA` to that directory or the directory for the actual installation.

If the plugin was configured directly as a hook and has no host data directory, SecretGuard uses `~/.cache/secretguard`. If the plugin root variable is absent in the shell, use the resolved absolute path to the installed plugin.

Run the self-test and fuzzer in the configured shell. In PowerShell, use a Python 3 launcher to run `scripts/guard.py --selftest` and `scripts/fuzz.py -v` directly, with the absolute paths to the scripts. In a POSIX shell, assign the resolved plugin root to `secretguard_root` before running these commands.

```bash
sh "$secretguard_root/scripts/run.sh" --selftest
python3 "$secretguard_root/scripts/fuzz.py" -v
```

- Summarise the result in one or two sentences: how many attacks were blocked, and whether there were any bypasses, false positives or errors.
- Any `BYPASS`, `FALSE POSITIVE` or `GUARD ERROR` is a real problem: show which disguise got through and propose a fix in `scripts/guard.py` (`variants()` is where de-obfuscation lives).
- If the self-test reports "built-in checks only", check `PATH` and the resolved data directory for `bin/gitleaks` (`bin/gitleaks.exe` on Windows). If the binary is in the data directory, rerun the self-test with that directory set. Suggest `--setup` only if the binary is absent from both locations. Setup downloads a pinned, checksum-verified Gitleaks binary.
