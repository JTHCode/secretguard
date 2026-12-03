#!/usr/bin/env python3
"""secretguard hook for Claude Code and Codex (same stdin JSON + exit-2 contract).

Blocks secrets in prompts and tool calls. Stdlib only; uses gitleaks when installed,
always runs a small regex pack too. Exit 2 = block (reason on stderr), 0 = allow.
Modes: (default) hook; --selftest [--quiet] health check; --session-start (SessionStart hook);
--setup [--quiet] download gitleaks now.
"""
import base64, binascii, codecs, glob, hashlib, io, json, os, platform, re, shutil, subprocess, sys
import tarfile, time, unicodedata, urllib.parse, urllib.request, zipfile

# gitleaks is downloaded once, from the official release, only if it is not already installed.
# Pinned version + SHA-256 (from the release's own checksums file); a mismatch is refused.
GL_VERSION = "8.30.0"
GL_PINNED = {
    "linux_x64": ("gitleaks_8.30.0_linux_x64.tar.gz", "79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e"),
    "linux_arm64": ("gitleaks_8.30.0_linux_arm64.tar.gz", "b4cbbb6ddf7d1b2a603088cd03a4e3f7ce48ee7fd449b51f7de6ee2906f5fa2f"),
    "darwin_x64": ("gitleaks_8.30.0_darwin_x64.tar.gz", "ca221d012d247080c2f6f61f4b7a83bffa2453806b0c195c795bbe9a8c775ed5"),
    "darwin_arm64": ("gitleaks_8.30.0_darwin_arm64.tar.gz", "b251ab2bcd4cd8ba9e56ff37698c033ebf38582b477d21ebd86586d927cf87e7"),
    "windows_x64": ("gitleaks_8.30.0_windows_x64.zip", "54fe94f644b832dd08e8c3a5915efb3bfa862386d59fb27ca0792cb687a83573"),
}
EXE = "gitleaks.exe" if os.name == "nt" else "gitleaks"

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
    v.add(codecs.encode(t, "rot13"))              # echo <scrambled> | tr a-zA-Z n-za-mN-ZA-M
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


def _data_dir():
    return (os.environ.get("CLAUDE_PLUGIN_DATA") or os.environ.get("PLUGIN_DATA")
            or os.path.join(os.path.expanduser("~"), ".cache", "secretguard"))


def _exe():
    own = os.path.join(_data_dir(), "bin", EXE)
    return shutil.which("gitleaks") or (own if os.path.isfile(own) else None)


def _gitleaks(blob):
    exe = _exe()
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


_RUNNERS = re.compile(r"\b(?:sh|bash|zsh|dash|ksh|python[\d.]*|node|nodejs|ruby|perl|php|source|eval|exec)\b")
_HEREDOC = re.compile(r"<<-?[ \t]*(['\"]?)(\w+)\1[^\n]*\n(.*?)\n[ \t]*\2[ \t]*(?=\n|$)", re.S)
_WRITE_TARGET = re.compile(r"(?:>>?|\btee(?:[ \t]+-a)?)[ \t]*[\"']?" + SENSITIVE.pattern)


def _inert(cmd):
    """Drop text that only writes or mentions a secrets file without reading it: heredoc bodies that are
    not run or expanded, write targets (`>> .env`), and echo/printf of plain text."""
    def heredoc(m):
        head = cmd[cmd.rfind("\n", 0, m.start()) + 1:m.start()]
        run = _RUNNERS.search(head) or "$(" in m[3] or "`" in m[3]
        return m[0] if run else cmd_marker
    cmd_marker = "<heredoc>"
    cmd = _HEREDOC.sub(heredoc, cmd)
    cmd = _WRITE_TARGET.sub("<write-target>", cmd)
    if re.match(r"\s*(?:echo|printf)\b", cmd) and not re.search(r"[`$|;&<]", cmd):
        return ""
    return cmd


def _bash_mentions_sensitive(cmd):
    cmd = _inert(cmd)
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
    ok = bool(scan(f'x="{fake}"')) and decide({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                                "tool_input": {"command": "cat .env"}}) is not None
    if not ok:
        print("secretguard: SELF-TEST FAILED, the guard is NOT protecting you", file=sys.stderr)
        return 1
    if not quiet:
        print("secretguard: ok (gitleaks + built-in checks)" if _exe() else "secretguard: ok (built-in checks only; run --setup to add gitleaks)")
    return 0


def _platform():
    arch = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine().lower())
    return f"{platform.system().lower()}_{arch}"


def setup(quiet):
    """Download the pinned gitleaks into the plugin data dir. Returns 0 on success."""
    marker = os.path.join(_data_dir(), "setup-failed")
    try:
        if _exe():
            return 0
        key = _platform()
        if key not in GL_PINNED:
            raise RuntimeError(f"no pinned gitleaks build for {key}")
        name, sha = GL_PINNED[key]
        url = f"https://github.com/gitleaks/gitleaks/releases/download/v{GL_VERSION}/{name}"
        with urllib.request.urlopen(url, timeout=60) as r:
            blob = r.read()
        if hashlib.sha256(blob).hexdigest() != sha:
            raise RuntimeError("checksum mismatch, refusing to install")
        if name.endswith(".zip"):
            data = zipfile.ZipFile(io.BytesIO(blob)).read(EXE)
        else:
            data = tarfile.open(fileobj=io.BytesIO(blob)).extractfile("gitleaks").read()
        bindir = os.path.join(_data_dir(), "bin")
        os.makedirs(bindir, exist_ok=True)
        tmp = os.path.join(bindir, f"{EXE}.{os.getpid()}.tmp")
        with open(tmp, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o755)
        os.replace(tmp, os.path.join(bindir, EXE))
        if os.path.exists(marker):
            os.remove(marker)
        if not quiet:
            print(f"secretguard: installed gitleaks {GL_VERSION} to {bindir}")
        return 0
    except Exception as e:
        try:
            os.makedirs(_data_dir(), exist_ok=True)
            open(marker, "w").write(f"{e}\n")
        except OSError:
            pass
        if not quiet:
            print(f"secretguard: could not set up gitleaks ({e}); using built-in checks only", file=sys.stderr)
        return 1


def session_start():
    """One-time setup, then a silent health check. Never blocks: the download runs in the background."""
    if not _exe():
        marker = os.path.join(_data_dir(), "setup-failed")
        if os.environ.get("SECRETGUARD_NO_DOWNLOAD") == "1":
            print("secretguard: using built-in checks only (gitleaks download is switched off).")
        elif os.path.exists(marker) and time.time() - os.path.getmtime(marker) < 86400:
            print(f"secretguard: using built-in checks only (gitleaks setup failed: {open(marker).read().strip()}).")
        else:
            kw = {"creationflags": 0x00000208} if os.name == "nt" else {"start_new_session": True}
            subprocess.Popen([sys.executable, os.path.abspath(__file__), "--setup", "--quiet"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
            print("secretguard: setting up gitleaks (one time, in the background). Built-in checks are active meanwhile.")
    return selftest(True)


def main():
    if "--session-start" in sys.argv:
        sys.exit(session_start())
    if "--setup" in sys.argv:
        sys.exit(setup("--quiet" in sys.argv))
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
