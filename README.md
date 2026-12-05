# SecretGuard

**Local checks that stop accidental credential leaks in Claude Code and Codex.**

Free, open source (MIT), and nothing leaves your computer.

## Contents

- [Why it exists](#why-it-exists)
- [What it does](#what-it-does)
- [Install](#install)
- [Verify it works](#verify-it-works)
- [Configuration](#configuration)
- [Limitations](#limitations)
- [Privacy and network use](#privacy-and-network-use)
- [Contributing](#contributing)
- [Status](#status)

---

## Why it exists

An AI coding assistant reads your files, runs commands, and sees whatever you paste. That is also how secrets leak:

- It opens `.env` "to understand the project" and now holds every password.
- You click "Don't ask again" on a command containing a password. The password is saved in a settings file, which you then commit to GitHub.
- It writes a key straight into your code and you push it.
- You paste an error message that contains your API key.

A leaked key can mean a surprise cloud bill, exposed customer data, or a hijacked account, plus rotating every key afterward.

---

## What it does

SecretGuard scans submitted prompts and supported tool inputs, and blocks the action when it finds a secret. On supported tool results it can withhold the result before the model sees it.

| It blocks | Example |
|---|---|
| Secrets in your messages | Pasting a log that contains `ghp_...` |
| Secrets in code the assistant writes or commands it runs | Writing `AWS_KEY = "AKIA..."` into a file |
| Reads and searches of secret files, including a search of a folder that holds one | `.env`, SSH keys, `~/.aws/credentials`, `.git-credentials`, private `*.pem`/`*.key` |
| Secrets files, and secrets in settings files, picked up by supported Git commands | `git add -A` with an un-ignored `.env` |
| Secrets in supported tool results | A command that prints a credential |

Disguised secrets (split into pieces, base64, hex) are decoded before checking.

**Deliberately allowed:** writing to `.env`, reading `.env.example`, and everyday commands like `git status` or `npm test`.

---

## Install

**Requirements:** Python 3 (check with `python3 --version`). Nothing else.

**gitleaks:** on first session start, SecretGuard downloads [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.0 for broader coverage. Until then, or if the download fails, built-in checks stay active.
- One file, one time, over HTTPS from the official `github.com/gitleaks/gitleaks` releases.
- Verified against a SHA-256 in SecretGuard's code and discarded on mismatch.
- Saved only in the plugin's data folder.
- Already have gitleaks? SecretGuard uses yours. To skip the download, set `SECRETGUARD_NO_DOWNLOAD=1`.

### Claude Code (terminal or desktop)

Tested with Claude Code 2.1.336; update older clients first. Run these one at a time:

```
/plugin marketplace add JTHCode/secretguard
/plugin install secretguard@secretguard
```

To install from a local folder, use `/plugin marketplace add /full/path/to/secretguard`. Then restart Claude Code or start a new session.

**Upgrading from 0.3 or earlier:** the marketplace was renamed from `secretguard-local` to `secretguard`. Run `/plugin marketplace remove secretguard-local`, then the two commands above. In a project's `.claude/settings.json`, replace `secretguard-local` with `secretguard` in both places. SecretGuard downloads Gitleaks again once, because the plugin's data folder name changes too.

### Claude Code on the web

**All projects:** open **Plugins** in the side menu, then **Add → Add marketplace → Add from repository**, paste this repo's link, and click **Sync**.

**One project:** add this to `.claude/settings.json` and commit it. Every web session on the project then loads the plugin.

```json
{
  "extraKnownMarketplaces": {
    "secretguard": { "source": { "source": "github", "repo": "JTHCode/secretguard" } }
  },
  "enabledPlugins": { "secretguard@secretguard": true }
}
```

Python is already available on the web environment. If your environment blocks `github.com`, SecretGuard falls back to built-in checks and says so at session start; allow `github.com` in the network settings for full coverage.

### Codex (terminal or desktop)

1. Put the `secretguard` folder somewhere permanent, such as `~/tools/secretguard`.
2. Add the following to `~/.codex/hooks.json`, replacing `/ABSOLUTE/PATH` with your real path. On Windows, use a Python 3 install that provides `py -3`.

   ```json
   {
     "hooks": {
       "UserPromptSubmit": [
         { "hooks": [ { "type": "command", "command": "sh \"/ABSOLUTE/PATH/secretguard/scripts/run.sh\" --codex", "command_windows": "py -3 \"C:/ABSOLUTE/PATH/secretguard/scripts/guard.py\" --codex" } ] }
       ],
       "PreToolUse": [
         { "hooks": [ { "type": "command", "command": "sh \"/ABSOLUTE/PATH/secretguard/scripts/run.sh\" --codex", "command_windows": "py -3 \"C:/ABSOLUTE/PATH/secretguard/scripts/guard.py\" --codex" } ] }
       ],
       "PostToolUse": [
         { "hooks": [ { "type": "command", "command": "sh \"/ABSOLUTE/PATH/secretguard/scripts/run.sh\" --codex", "command_windows": "py -3 \"C:/ABSOLUTE/PATH/secretguard/scripts/guard.py\" --codex" } ] }
       ],
       "SessionStart": [
         { "hooks": [ { "type": "command", "command": "sh \"/ABSOLUTE/PATH/secretguard/scripts/run.sh\" --codex --session-start", "command_windows": "py -3 \"C:/ABSOLUTE/PATH/secretguard/scripts/guard.py\" --codex --session-start" } ] }
       ]
     }
   }
   ```
3. **Approve the hooks.** Codex will not run them until you do: type `/hooks` in the terminal, or use **Review hooks** (or Settings → Hooks) in the desktop app.

If your Codex version supports plugins, you can install the folder as a plugin instead.

---

## Verify it works

Run from the secretguard folder.

| Check | How | Expected |
|---|---|---|
| Quick check | `sh scripts/run.sh --selftest` | `secretguard: ok (gitleaks + built-in checks)`. If it says "built-in checks only", run `sh scripts/run.sh --setup` to fetch gitleaks. |
| Attack test | `python3 scripts/fuzz.py` | About 600 disguised fake secrets, e.g. `caught: 571   BYPASSES: 0`. Any bypass is listed. |
| Via your assistant | Say: *"Run the secretguard-fuzz skill."* | Same attack test, run for you. |
| Live | Ask your assistant to `cat .env` | Blocked with a short explanation. |
| Regression tests | `python -m unittest discover -s tests -v` | All pass. Install the pinned gitleaks first to also test scanner health and malformed-config handling. |

### Troubleshooting

Two different things can look like "SecretGuard is not working": an **inactive hook** (the client never runs the script) and an **unavailable optional scanner** (the hook runs, but only built-in checks are active). The first command below tells them apart.

| Symptom | Likely cause | Exact check | Expected |
|---|---|---|---|
| Nothing is blocked after installing | Hook not approved or plugin not loaded in this session | `sh scripts/run.sh --selftest` | `secretguard: ok (...)`. This proves the script runs; if it does, the problem is client-side hook approval, not the scanner. |
| Self-test says `built-in checks only` | gitleaks not installed yet, or the pinned download was skipped/blocked | `sh scripts/run.sh --setup` | Downloads the pinned 8.30.0 binary over HTTPS and verifies its SHA-256; after that the self-test mentions gitleaks. Set `SECRETGUARD_NO_DOWNLOAD=1` only if you install it yourself. |
| Codex never calls the hook | Hooks not approved after editing `~/.codex/hooks.json` | `/hooks` in the terminal, or **Review hooks** in the desktop app | The four SecretGuard commands appear and are enabled. Re-approve after changing the file. |
| Windows hook fails with "python3 not found" | Windows uses the `py -3` launcher, not `python3` | `py -3 --version` | A Python 3 version. Use the `command_windows` entries from the Codex snippet above. |
| Unix hook fails with "sh not found" | Shell launcher missing or a different shell is configured | `sh -c 'echo ok'` | `ok`. The hook entries call `sh scripts/run.sh`. |
| False positives after upgrading | Old plugin name still active (`secretguard-local`) | `/plugin marketplace list` | Only `secretguard` is present; remove the old marketplace as described in the upgrade note above. |
| Fuzz test reports a bypass | A rule regressed; do not ignore it | `python3 scripts/fuzz.py --seed 1` | `BYPASSES: 0`. Any listed input is a real gap worth reporting. |

All commands above were run on Linux with Python 3.14; the Windows `py -3` and client-specific `/hooks` paths are documented from the plugin configuration and were **not** executed on Windows here. Examples use only generated fake values — never paste a real credential into a check.

---

## Configuration

| Setting | Effect |
|---|---|
| `SECRETGUARD_OFF=1` | Disable for one session. |
| `SECRETGUARD_NO_DOWNLOAD=1` | Never download gitleaks; use built-in checks (or your own gitleaks). |

If something harmless is blocked, the message names the rule that fired. You can run the command yourself in your own terminal.

---

## Limitations

SecretGuard is a safety net, not a substitute for good habits. Keep secrets in environment variables or a secret manager, and rotate any key you think leaked.

- **Determined attackers can win.** Secrets assembled while a command runs (e.g. joining two variables) cannot be spotted by reading the text.
- **Result coverage depends on the host.** Claude Code hooks can replace flagged Bash, PowerShell, Read, Grep, WebFetch, and connected MCP results. Codex hooks can replace results for tools that emit a supported `PostToolUse` event. Other tools outside that coverage can still expose data.
- **Output filtering runs after execution.** It cannot undo writes or network calls, and the host may record original results before a hook replaces them. Output scanning matches known secret formats, so a secret that a command reshapes (for example with `tr` or `xxd`) can get through.
- **Git checks focus on settings and secrets files.** Use a repository secret scanner for the rest of the index and commit history.

---

## Privacy and network use

- **Runs:** hooks on prompt submit, before and after supported tools, and at session start, via `scripts/guard.py` (directly or through `scripts/run.sh`). It uses only Python's standard library, plus gitleaks when available. If gitleaks errors, built-in checks stay active and a diagnostic is shown. If the guard itself fails, it blocks the call or withholds the result rather than letting it through.
- **Sends:** nothing. No uploads, telemetry, or accounts.
- **Fetches:** the gitleaks release described under [Install](#install), from `github.com` and `release-assets.githubusercontent.com`.
- **Writes:** only inside the plugin's data folder (the gitleaks binary, and a small note if the download failed). It never edits your files, project, or Claude's permission settings.

See [PRIVACY.md](PRIVACY.md). Questions and bug reports: [issue tracker](https://github.com/JTHCode/secretguard/issues).

---

## Contributing

Contributions are welcome! Start with the [contribution guide](CONTRIBUTING.md), browse [good first issues](https://github.com/JTHCode/secretguard/labels/good%20first%20issue), or propose an improvement in the issue tracker. Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

### Codebase overview

| Path | Role |
|---|---|
| `scripts/guard.py` | Secret detection, hook handling, scanner setup and health checks |
| `scripts/paths.py` | Sensitive-file and Git settings checks |
| `scripts/run.sh` and `hooks/` | Hook launchers and host configuration |
| `.claude-plugin/` and `.codex-plugin/` | Plugin manifests |
| `scripts/fuzz.py`, `skills/`, and `tests/` | Synthetic credential fuzzing, assistant skill, and regression tests |

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and testing instructions.

---

## Status

Version 0.4, MIT licensed. The regression tests exercise the guard independently of the host, so verify hook activation in the client you use, especially after changing its configuration or upgrading. Reports and fixes welcome.
