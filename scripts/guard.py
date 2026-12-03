#!/usr/bin/env python3
"""secretguard hook for Claude Code and Codex (same stdin JSON + exit-2 contract).

Blocks secrets in prompts and tool calls. Stdlib only; uses gitleaks when installed,
always runs a small regex pack too. Exit 2 = block (reason on stderr), 0 = allow.
Modes: (default) hook; --selftest [--quiet] health check.
"""
import base64, binascii, glob, json, os, re, shutil, subprocess, sys, unicodedata, urllib.parse

# High-confidence patterns only; gitleaks supplies breadth when present.
PACK = {
    "aws-key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "github-token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b",
    "anthropic-key": r"\bsk-ant-[A-Za-z0-9_\-]{20,}",
    "openai-key": r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}",
    "slack-token": r"\bxox[abprs]-[A-Za-z0-9-]{20,}",
    "stripe-key": r"\b[sr]k_live_[A-Za-z0-9]{20,}",
    "google-key": r"\bAIza[0-9A-Za-z_\-]{35}\b",
    "private-key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "jwt": r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
}
PACK = {k: re.compile(v) for k, v in PACK.items()}

SENSITIVE = re.compile(
    r"(?<![\w.-])(?:[\w./~$-]*/)?(?:\.env(?:\.[\w.-]+)?|\.npmrc|\.netrc|\.pgpass|id_(?:rsa|ed25519|ecdsa|dsa)"
    r"|\.aws/credentials|[\w.-]+\.(?:pem|p12|pfx))(?![\w-])")
SAFE_SUFFIX = re.compile(r"\.(?:example|sample|template|dist)$")
FILE_TOOLS = {"Read", "Write", "Edit", "MultiEdit", "NotebookEdit"}


def _strings(o):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for v in o.values():
            yield from _strings(v)
    elif isinstance(o, (list, tuple)):
        for v in o:
            yield from _strings(v)


def _decode_escapes(t):
    t = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), t)
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), t)


def variants(text):
    """Return distinct de-obfuscated views of text. Undoes the cheap bypasses; not runtime assembly."""
    v = {text}
    t = unicodedata.normalize("NFKC", text)
    t = re.sub(r"[​-‏⁠﻿]", "", t)
    v.add(t)
    t = _decode_escapes(t)
    v.add(t)
    t = urllib.parse.unquote(t)
    v.add(t)
    t = re.sub(r"\$\{?IFS[^}\s]*\}?", " ", t)
    v.add(t)
    t = re.sub(r"""['"\\`]""", "", t)          # AK''IA..., A\K\I\A...
    v.add(t)
    v.add(re.sub(r"\s+", "", t))                  # line-wrapped / space-split
    v.add(t[::-1])                                # echo <reversed> | rev
    for base in list(v):
        for tok in re.findall(r"[A-Za-z0-9+/_=-]{16,}", base):
            try:
                v.add(base64.b64decode(tok + "=" * (-len(tok) % 4), altchars=b"-_" if "-" in tok or "_" in tok else None).decode("utf-8"))
            except Exception:
                pass
        for tok in re.findall(r"(?:[0-9a-fA-F]{2}){10,}", base):
            try:
                v.add(binascii.unhexlify(tok).decode("utf-8"))
            except Exception:
                pass
    return v


def _gitleaks(blob):
    exe = shutil.which("gitleaks")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "stdin", "--no-banner", "--no-color", "--redact", "--log-level", "error",
                            "--report-format", "json", "--report-path", "-"],
                           input=blob, capture_output=True, text=True, timeout=20)
        if r.returncode == 1:
            try:
                return json.loads(r.stdout)[0].get("RuleID", "gitleaks")
            except Exception:
                return "gitleaks"
        return "" if r.returncode == 0 else None
    except Exception:
        return None


def scan(*texts):
    """Return a rule name if any text (or a de-obfuscated view) looks like a secret, else ''.
    Each text is de-obfuscated on its own so a neighbouring field can't glue onto it."""
    views = set()
    for t in texts:
        views |= variants(t)
    for view in views:
        for name, rx in PACK.items():
            if rx.search(view):
                return name
    return _gitleaks("\n".join(views)) or ""


def _sensitive_path(p):
    return bool(p) and bool(SENSITIVE.search(p)) and not SAFE_SUFFIX.search(p)


def _bash_mentions_sensitive(cmd):
    return any(_sensitive_path(m.group(0)) for view in variants(cmd) for m in SENSITIVE.finditer(view))


def _scan_settings(cwd):
    pats = [".claude/settings*.json", ".codex/*.json", ".codex/*.toml", ".mcp.json"]
    for pat in pats:
        for f in glob.glob(os.path.join(cwd or ".", pat)):
            try:
                hit = scan(open(f, errors="replace").read())
            except OSError:
                continue
            if hit:
                return f, hit
    return None


def decide(ev):
    """Return (rule, why) to block, or None to allow."""
    event, tool = ev.get("hook_event_name", ""), ev.get("tool_name", "")
    if event == "UserPromptSubmit":
        hit = scan(ev.get("prompt", ""))
        return (hit, "your message contains a possible secret; remove it and use an env var or secret manager") if hit else None
    if event != "PreToolUse":
        return None
    ti = ev.get("tool_input") or {}
    path = ti.get("file_path") or ti.get("path") or ""
    if tool in FILE_TOOLS:
        if _sensitive_path(path):
            if tool == "Read":
                return "sensitive-file", f"reading {os.path.basename(path)} would expose its secrets to the model"
            return None  # writing a secrets file is normal; don't scan its content
    cmd = ti.get("command") if isinstance(ti.get("command"), str) else ""
    if cmd:
        if tool == "Bash" and _bash_mentions_sensitive(cmd):
            return "sensitive-file", "this command touches a secrets file (.env, ssh key, credentials); run it yourself instead"
        if tool == "Bash" and re.search(r"\bgit\b[^|;&\n]*\b(commit|push|add)\b", cmd):
            found = _scan_settings(ev.get("cwd"))
            if found:
                return found[1], f"{found[0]} contains a possible secret (saved permission rules?); remove it before committing"
    hit = scan(*_strings(ti))
    return (hit, "tool input contains a possible secret; use an env var or secret manager instead") if hit else None


def selftest(quiet):
    fake = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5"
    engine = "gitleaks" if shutil.which("gitleaks") else "regex-only"
    ok = bool(scan(f'x="{fake}"')) and decide({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                                "tool_input": {"command": "cat .env"}}) is not None
    if not ok:
        print("secretguard: SELF-TEST FAILED, the guard is NOT protecting you", file=sys.stderr)
        return 1
    if engine == "regex-only":
        print("secretguard: gitleaks not found; running regex-only (narrower coverage). Install gitleaks for full coverage.")
    elif not quiet:
        print("secretguard: ok (gitleaks + regex)")
    return 0


def main():
    if "--selftest" in sys.argv:
        sys.exit(selftest("--quiet" in sys.argv))
    if os.environ.get("SECRETGUARD_OFF") == "1":
        sys.exit(0)
    try:
        ev = json.load(sys.stdin)
        res = decide(ev)
    except Exception as e:  # never brick the session on our own bug; selftest/fuzz surface breakage
        print(f"secretguard: internal error, NOT checked: {e}", file=sys.stderr)
        sys.exit(1)
    if res:
        print(f"secretguard blocked this ({res[0]}): {res[1]}. Set SECRETGUARD_OFF=1 to bypass deliberately.", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
