# Privacy

secretguard collects nothing and sends nothing anywhere.

- **Everything is checked on your own computer.** Your prompts, commands and file contents are scanned locally and are never uploaded, logged to a server, or shared.
- **No accounts, no analytics, no telemetry.**
- **No data is stored** other than, if the one-time download fails, a small text file in the plugin's data folder that records the error message so the download isn't retried on every session.

## The one network request

The first time it runs, secretguard downloads a single file: the gitleaks release for your system, from the official `github.com/gitleaks/gitleaks` releases page (GitHub serves the file from `release-assets.githubusercontent.com`). The request contains no information about you or your work, only the standard details any download sends (your IP address and your computer's type). The file is verified against a fingerprint (SHA-256) built into the plugin and discarded if it does not match. Set `SECRETGUARD_NO_DOWNLOAD=1` to turn the download off entirely.

## Questions

Open an issue at https://github.com/JTHCode/secretguard/issues.
