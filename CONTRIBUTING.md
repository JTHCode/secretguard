# Contributing to SecretGuard

Thanks for helping make AI coding assistants safer. Documentation improvements, compatibility fixes, regression tests, and detection improvements are welcome.

## Getting started

1. Browse the [open issues](https://github.com/JTHCode/secretguard/issues) or [good first issues](https://github.com/JTHCode/secretguard/labels/good%20first%20issue). For a larger change, discuss the approach in an issue before implementing it.
2. Fork the repository on GitHub, clone your fork, and create a branch from the latest `main`.
3. Install Python 3 and Git. No Python packages are required. PowerShell is needed for Windows launcher tests.

```sh
git clone https://github.com/YOUR-USERNAME/secretguard.git
cd secretguard
git switch -c your-change
```

## Project layout

- `scripts/guard.py` — detection, hook handling, scanner setup and health checks.
- `scripts/paths.py` — sensitive-file and Git settings checks.
- `scripts/run.sh` — Unix Python launcher.
- `hooks/` — Claude Code and Codex hook configuration.
- `.claude-plugin/` and `.codex-plugin/` — plugin metadata.
- `scripts/fuzz.py` and `skills/secretguard-fuzz/` — synthetic credential fuzz tests and assistant integration.
- `tests/` — regression and Windows launcher tests.

## Testing

Run from the repository root. Substitute `python3` or `py -3` if your system uses a different Python launcher.

```sh
python -m unittest discover -s tests -v
python scripts/fuzz.py --seed 1
python scripts/guard.py --selftest
```

To exercise Gitleaks integration, install the pinned scanner using `python scripts/guard.py --setup`, then rerun the self-test and regression suite. The built-in-only self-test is also valid for checking fallback behavior; scanner-specific tests are skipped when Gitleaks is unavailable. CI exercises the supported runner platforms but does not replace live host testing. If your change affects hooks, also test in the relevant Claude Code or Codex client and describe the client version and platform in your PR.

## Contribution standards

- Keep changes focused and consistent with the existing standard-library Python approach.
- For detection changes, add regression cases for both synthetic credentials that should be blocked and legitimate inputs that should remain allowed.
- Use only generated, fictitious credentials and disposable test files. Never submit real secrets, personal logs, or sensitive project data, including in screenshots and test output.
- Preserve local scanning and the documented privacy guarantees. Discuss changes to dependencies, networking, download verification, storage, or hook behavior before implementing them.
- Report security vulnerabilities privately using [SECURITY.md](SECURITY.md), not public issues or pull requests.
- Update the relevant documentation if behavior changes. Do not present test results as a guarantee of complete protection.

## Submit a pull request

Push your branch to your fork and open a pull request against `JTHCode/secretguard:main`. Fill out the PR template, link the relevant issue, and summarize tests you actually ran. A maintainer will review the change and may request revisions before merging. Contributions are submitted under the project's [MIT license](LICENSE).
