# Security policy

SecretGuard is a local safety net for accidental credential exposure, not a complete security boundary. See the [limitations in the README](README.md#limitations).

## Supported versions

While SecretGuard is in early development, security fixes are intended for the latest published plugin version and the current default branch. Older versions may not receive backported fixes. Update to the latest available version when a fix is released.

## Reporting a vulnerability

Please report suspected vulnerabilities privately using [GitHub's private vulnerability reporting form](https://github.com/JTHCode/secretguard/security/advisories/new) when it is available.

If the form is unavailable, contact the maintainer via [their GitHub profile](https://github.com/JTHCode) using a private contact method if one is listed. Otherwise, open an issue requesting a private reporting channel **without including any vulnerability details**.

Include the affected plugin version, host and version (Claude Code or Codex), operating system, a concise description of the impact, and reproducible steps using only synthetic credentials and disposable files. Redact sensitive logs, paths and identifying information. Never include live credentials, even in a private report.

Please allow the maintainer a reasonable opportunity to investigate and coordinate a fix before public disclosure. This is a small project; there is no guaranteed response time. Ordinary bugs and feature requests that do not expose security weaknesses can go to the public issue tracker.

If you suspect a real credential was exposed, revoke or rotate it promptly; a plugin update cannot undo exposure.
