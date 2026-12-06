# Changelog

## Unreleased

### Fewer false positives
- Recognize Git's `-C` option when evaluating safe Git operations, avoiding false positives for harmless commands that mention `.env`.

## 0.4.0

**Upgrading:** the Claude Code marketplace is now named `secretguard` instead of `secretguard-local`, so the plugin installs as `secretguard@secretguard`. Remove the old marketplace and add it again; see [Install](README.md#install).

### Fewer ways for secrets to get through
- Hooks now also cover Grep, WebFetch, WebSearch, and Agent/Task.
- Grep on a secrets file is refused. A Grep across a folder is withheld if any result line comes from a secrets file, whatever the value looks like.
- Grep and WebFetch results that contain a secret are now really withheld. Claude Code ignored the earlier plain-text replacement for these tools.
- An internal error now blocks the call or withholds the result instead of letting it through.
- Shell globs (`.e?v`), read-write redirects, and heredocs that feed anything other than `cat`/`tee` are checked against secrets files.
- More secrets files are recognised: `*.env` variants, `.envrc`, non-public files in `.ssh`, `*.key`, `.git-credentials`, `.pypirc`, kube and docker configs, `*.tfstate`, and Windows path aliases.
- Private keys are caught behind line numbers, string literals, or blank lines.
- The guard sees through string concatenation, invisible Unicode, `\0NNN` octal, `$'..'` quoting, and tokens split across numbered Grep lines.
- Git checks apply to every part of a chained command, and refuse to stage a new or changed secrets file.

### Fewer false positives
- Each `&&` / `||` / `;` part of a command is judged on its own.
- Commands that use a secrets file without printing it are allowed, for example `chmod`, `rm`, `ls`, `ssh-add`, `git rm --cached`, `git commit -m "...env..."`, and `--env-file .env`.
- A `.pem` file counts as secret only if it holds a private key.
- Placeholders such as `ghp_xxxx…`, "your-key-here" values, and the AWS documentation example key are ignored.
- Prose that names a token prefix, and kebab-case branch names, are no longer read as tokens.

## 0.3.0 and earlier

See the [commit history](https://github.com/JTHCode/secretguard/commits/main).
