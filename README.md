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

You need:

1. **Python 3** (most computers already have it). Check with `python3 --version`.
2. **gitleaks** (recommended). It makes the checking much broader. Without it secretguard still works, but with a smaller set of checks, and it will tell you so when a session starts.
   - Mac: `brew install gitleaks`
   - Linux and Windows: see the [gitleaks install page](https://github.com/gitleaks/gitleaks#installing)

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
3. For full coverage, add gitleaks to your environment's setup script (cloud environment settings). This is optional; without it you get the narrower built-in checks.

Python is already available on the Claude web environment.

### Codex (terminal or desktop app)

Codex plugin support is newer and still changing, so the most reliable method is to add the hooks yourself. It takes about two minutes.

1. Put the `secretguard` folder somewhere permanent, for example `~/tools/secretguard`.
2. Open (or create) the file `~/.codex/hooks.json` and add this, replacing the path with your real one:

   ```json
   {
     "hooks": {
       "UserPromptSubmit": [
         { "hooks": [ { "type": "command", "command": "python3 /ABSOLUTE/PATH/secretguard/scripts/guard.py" } ] }
       ],
       "PreToolUse": [
         { "matcher": "Bash|Read|Write|Edit|apply_patch",
           "hooks": [ { "type": "command", "command": "python3 /ABSOLUTE/PATH/secretguard/scripts/guard.py" } ] }
       ],
       "SessionStart": [
         { "hooks": [ { "type": "command", "command": "python3 /ABSOLUTE/PATH/secretguard/scripts/guard.py --selftest --quiet" } ] }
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
python3 scripts/guard.py --selftest
```

You should see `secretguard: ok (gitleaks + regex)`. If it says "regex-only", gitleaks is not installed.

**2. Try to fool it.** Run the built-in attack test:

```
python3 scripts/fuzz.py
```

It tries about 600 disguised fake secrets and prints something like `BYPASSES: 0`. If anything gets through, it shows you exactly what.

**3. Ask your assistant to do it.** In either tool, just say: *"Run the secretguard-fuzz skill."*

**4. See it in action.** Ask your assistant to `cat .env`. It should be stopped with a short explanation.

## What it cannot do

No tool is perfect, and we would rather you know where the gaps are:

- **A determined attacker can still win.** Secrets that are built up piece by piece while a command runs (for example, joining two variables together) cannot be spotted by reading the text. The test lists these as "known limits".
- **It checks what goes in, not what comes back.** If a command prints a secret, secretguard cannot erase it from the assistant's view after the fact.
- **It does not watch every tool.** Connected tools (MCP) and web access are not covered yet.
- **Windows:** needs `python3` to be on your PATH.
- **It is a safety net, not a substitute for good habits.** Keep secrets in environment variables or a secret manager, and rotate any key you think leaked.

## Tuning

- **Turn it off for one session on purpose:** set `SECRETGUARD_OFF=1`.
- **Blocked something harmless?** It tells you which rule fired. You can run the command yourself in your own terminal.

## Status

Early version (0.1, MIT licensed). Tested with the built-in attack suite and Claude's plugin validator. The Codex setup follows OpenAI's documentation but has not yet been tested on a live Codex install, and the Claude web setup has not been tested in a live web session. Reports and fixes welcome.
