# secretguard

**A safety net that stops your AI coding assistant from seeing or leaking your passwords and API keys.**

Works with Claude Code and Codex.

---

## The problem, in plain English

When you use an AI coding assistant, it can read your files, run commands, and see whatever you paste into the chat. That is what makes it useful. It is also how secrets leak.

Things that really happen:

- You paste an error message into the chat and it has your API key in it.
- The assistant opens your `.env` file "to understand the project" and now has every password in it.
- You click "Don't ask again" on a command that had a password in it. The password gets saved in a settings file. You commit that file to GitHub. Now it is public.
- The assistant writes a key straight into your code, and you push it without noticing.

A leaked key can mean someone else running up your cloud bill, reading your customers' data, or taking over your accounts. Cleaning it up means rotating every key and hoping nobody used them in the meantime.

## What secretguard does

secretguard sits quietly in the background and checks everything going in and out of your assistant. If it spots a secret, it **stops the action** and tells you why, in one sentence. Then you fix it and carry on.

It blocks:

| What | Example |
|---|---|
| Secrets in your messages | Pasting a log that contains `ghp_...` (a GitHub token) |
| Secrets in code the assistant writes or commands it runs | Writing `AWS_KEY = "AKIA..."` into a file |
| Reading your secret files | `.env`, SSH keys, `~/.aws/credentials` |
| Secrets about to be committed | A saved settings file that contains a password |

It is smart about tricks too. Secrets that have been disguised (split into pieces, scrambled with base64, spelled out in hex) get decoded before they are checked, so a sneaky command does not slip through by accident.

Things it deliberately lets through: writing to your `.env` file (that is normal), reading `.env.example` (it has no real secrets), and everyday commands like `git status` or `npm test`.

## Why you will like it

- **Set it and forget it.** Install once. After that it only speaks up when something is actually wrong.
- **It protects you from the assistant and from yourself.** Mistakes happen when you are tired or in a hurry.
- **It checks itself.** Most safety tools just claim to work. secretguard includes a built-in test that attacks its own rules with about 600 disguised fake secrets, and tells you if any get through. A guard that quietly stops working is worse than no guard, so it also warns you at the start of each session if something is wrong.
- **Same protection in both tools.** One plugin, Claude Code and Codex.
- **Nothing leaves your computer.** Everything is checked locally. No accounts, no uploads.
- **Free and open source.** It is built on [gitleaks](https://github.com/gitleaks/gitleaks), a well-known open source secret scanner.

## Before you install

You only need **Python 3**, which most computers already have. Check with `python3 --version`.

Everything else sets itself up. The first time you start a session, secretguard quietly downloads [gitleaks](https://github.com/gitleaks/gitleaks) (a well-known open source secret scanner) in the background, so you get the broadest checking without installing anything by hand. Until the download finishes, and if it can't download for any reason, secretguard keeps protecting you with its built-in checks.

**What gets downloaded, exactly:** one file, gitleaks 8.30.0, from the official `github.com/gitleaks/gitleaks` releases page, over HTTPS, one time. It is checked against a fingerprint (SHA-256) that is written into secretguard's code, and if it doesn't match, it is thrown away. It is saved in the plugin's own data folder and nowhere else. Already have gitleaks installed? secretguard uses yours and downloads nothing. Don't want any download? Set `SECRETGUARD_NO_DOWNLOAD=1`.

> The plugin lives at https://github.com/JTHCode/secretguard. The steps below use that address. Installing from a folder on your own computer? Use the folder path instead.

---

## Install

### Claude Code (terminal or desktop app)

Open Claude Code and run these two commands, one at a time:

```
/plugin marketplace add JTHCode/secretguard
/plugin install secretguard@secretguard-local
```

Using a folder on your own computer instead of GitHub? Use the folder path:

```
/plugin marketplace add /full/path/to/secretguard
```

Restart Claude Code, or start a new session. You are done.

### Claude Code on the web

On the web, each session runs on a fresh cloud computer, so the plugin has to be switched on for your project rather than installed by hand.

1. In the project you work on, create or edit the file `.claude/settings.json` and add:

   ```json
   {
     "extraKnownMarketplaces": {
       "secretguard-local": { "source": { "source": "github", "repo": "JTHCode/secretguard" } }
     },
     "enabledPlugins": { "secretguard@secretguard-local": true }
   }
   ```
2. Commit that file. Every web session on that project now loads the plugin.
3. That's it. The first session downloads gitleaks by itself. If your cloud environment blocks `github.com` downloads, secretguard still works with its built-in checks and tells you so at the start of the session. To get the full checks, allow `github.com` in your environment's network settings.

Python is already available on the Claude web environment.

### Codex (terminal or desktop app)

Codex plugin support is newer and still changing, so the most reliable method is to add the hooks yourself. It takes about two minutes.

1. Put the `secretguard` folder somewhere permanent, for example `~/tools/secretguard`.
2. Open (or create) the file `~/.codex/hooks.json` and add this, replacing the path with your real one:

   ```json
   {
     "hooks": {
       "UserPromptSubmit": [
         { "hooks": [ { "type": "command", "command": "sh /ABSOLUTE/PATH/secretguard/scripts/run.sh" } ] }
       ],
       "PreToolUse": [
         { "matcher": "Bash|Read|Write|Edit|apply_patch",
           "hooks": [ { "type": "command", "command": "sh /ABSOLUTE/PATH/secretguard/scripts/run.sh" } ] }
       ],
       "SessionStart": [
         { "hooks": [ { "type": "command", "command": "sh /ABSOLUTE/PATH/secretguard/scripts/run.sh --session-start" } ] }
       ]
     }
   }
   ```
3. **Approve it.** Codex asks you to review and trust new hooks before they run. In the terminal, type `/hooks`. In the desktop app, use **Review hooks** (or Settings, then Hooks). If you skip this step, the guard will not be active.

If your version of Codex supports installing plugins directly, you can use the folder as a plugin instead.

**Not supported:** Codex running in the cloud (web). As far as we can tell, personal accounts cannot run custom hooks there.

---

## Check that it works

**1. Quick check.** In a terminal, from the secretguard folder:

```
sh scripts/run.sh --selftest
```

You should see `secretguard: ok (gitleaks + built-in checks)`. If it says "built-in checks only", gitleaks has not been downloaded yet; run `sh scripts/run.sh --setup` to fetch it now.

**2. Try to fool it.** Run the built-in attack test:

```
python3 scripts/fuzz.py
```

It tries about 600 disguised fake secrets and prints something like `caught: 571   BYPASSES: 0`. If anything gets through, it shows you exactly what.

**3. Ask your assistant to do it.** In either tool, just say: *"Run the secretguard-fuzz skill."*

**4. See it in action.** Ask your assistant to `cat .env`. It should be stopped with a short explanation.

## What it cannot do

No tool is perfect, and we would rather you know where the gaps are:

- **A determined attacker can still win.** Secrets that are built up piece by piece while a command runs (for example, joining two variables together) cannot be spotted by reading the text.
- **It checks what goes in, not what comes back.** If a command prints a secret, secretguard cannot erase it from the assistant's view after the fact.
- **It does not watch every tool.** Connected tools (MCP) and web access are not covered yet.
- **Windows:** needs Python 3 (`python3`, `python` or `py`) and a `sh` shell, which comes with Git for Windows.
- **It is a safety net, not a substitute for good habits.** Keep secrets in environment variables or a secret manager, and rotate any key you think leaked.

## What it runs, sends and fetches

Plain answers, for anyone deciding whether to trust it:

- **Runs:** three hooks (when you send a message, before a tool runs, and when a session starts). They run `scripts/run.sh`, which starts `scripts/guard.py`. Both are short, readable, unminified code in this repository, and `guard.py` uses only Python's standard library. If gitleaks is present, `guard.py` also runs it on the text being checked.
- **Sends:** nothing. Your prompts, commands and files are never uploaded anywhere. There is no telemetry and no account.
- **Fetches:** one file, once: the gitleaks release for your system (see "Before you install"), from `github.com` and `release-assets.githubusercontent.com`. It is verified against a SHA-256 written in `guard.py` and discarded on a mismatch.
- **Writes:** only inside the plugin's own data folder: the downloaded gitleaks, and a small note if the download failed. It never edits your files, your project, or Claude's permission settings.
- **Privacy and support:** see [PRIVACY.md](PRIVACY.md). Questions and bug reports go to the [issue tracker](https://github.com/JTHCode/secretguard/issues).

## Tuning

- **Turn it off for one session on purpose:** set `SECRETGUARD_OFF=1`.
- **No automatic download:** set `SECRETGUARD_NO_DOWNLOAD=1` and secretguard uses its built-in checks (or your own gitleaks, if you have one).
- **Blocked something harmless?** It tells you which rule fired. You can run the command yourself in your own terminal.

## Status

Version 0.3, MIT licensed. Tested with the built-in attack suite and Claude's plugin validator. The Codex setup follows OpenAI's documentation but has not yet been tested on a live Codex install, and the Claude web setup has not been tested in a live web session. Reports and fixes welcome.
