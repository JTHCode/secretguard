#!/usr/bin/env python3
"""secretguard hook for Claude Code and Codex (same stdin JSON + exit-2 contract).

Blocks secrets in prompts and tool calls. Stdlib only; uses gitleaks when installed,
always runs a small regex pack too. Exit 2 = block (reason on stderr), 0 = allow.
Modes: (default) hook; --selftest [--quiet] health check; --session-start (SessionStart hook);
--setup [--quiet] download gitleaks now.
"""
import base64, binascii, codecs, hashlib, io, json, os, platform, re, shutil, subprocess, sys
import fnmatch, shlex, tarfile, time, unicodedata, urllib.parse, urllib.request, zipfile

from paths import SENSITIVE, command_segments, env_guide, git_settings, safe_file_operation, sensitive_path, shell_words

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
    "openai-key": r"\bsk-(?:proj-)?(?=[A-Za-z0-9_\-]*[A-Z])(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]{32,}",
    "slack-token": r"\bxox[abprs]-[A-Za-z0-9-]{20,}",
    "stripe-key": r"\b[sr]k_live_[A-Za-z0-9]{20,}",
    "google-key": r"\bAIza[0-9A-Za-z_\-]{35}\b",
    "private-key": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[ \t]*(?:\r?\n[+ \t]*)?[A-Za-z0-9+/]{16,}",
    "private-key-embedded": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,200}?(?:MII[A-Za-z0-9+/]{8}|MC4C|MHcC|b3BlbnNzaC1rZXktdjE|Proc-Type:)",
    "jwt": r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
}
PACK = {k: re.compile(v) for k, v in PACK.items()}

FILE_TOOLS = {"Read", "Write", "Edit", "MultiEdit", "NotebookEdit"}
FIXTURE_MARKERS = re.compile(r"\b(?:ghp_X{36}|sk-A{32})\b")
PEM_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
PEM_PAYLOAD = re.compile(r"[ \t]*(?:\r?\n[+ \t]*)?(?:[A-Za-z0-9+/]{16,}|Proc-Type:|DEK-Info:)")
GL_DETECTION = 42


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
    return re.sub(r"\\0?([0-7]{3})", lambda m: chr(int(m[1], 8)), t)


_GREP_PREFIX = re.compile(r"(?m)^(?:[^\n]*?[:-])?\d+[:-]")


def variants(text, squeezed=None):
    """Return distinct de-obfuscated views of text. Undoes the cheap bypasses; not runtime assembly.
    Views made by deleting whitespace are also added to `squeezed`, since they can glue prose into a token."""
    v = {text}
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if unicodedata.category(c) not in ("Cf", "Mn", "Me"))
    v.add(t)
    t = _decode_escapes(t)
    v.add(t)
    t = urllib.parse.unquote(t)
    v.add(t)
    t = re.sub(r"\$\{?IFS[^}\s]*\}?", " ", t)
    v.add(t)
    t = re.sub(r"\$(?=')", "", t)                  # $'..' ANSI-C quoting
    t = re.sub(r"""['"`]\s*(?:[+.,]|\}\s*\$\{)?\s*['"`]""", "", t)  # 'ab' + 'cd', "ab" "cd", ${'ab'}${'cd'}
    t = re.sub(r"""['"\\`]""", "", t)          # AK''IA..., A\K\I\A...
    v.add(t)
    joined = re.sub(r"\s+", "", t)                # line-wrapped / space-split
    unprefixed = re.sub(r"\s+", "", _GREP_PREFIX.sub("", t))  # the same, for Grep output with line numbers
    for view in {joined, unprefixed} - {t}:
        v.add(view)
        if squeezed is not None:
            squeezed.add(view)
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


def _gitleaks(blob, accept=lambda secret: True):
    exe = _exe()
    if not exe:
        return "", ""
    try:
        r = subprocess.run([exe, "stdin", "--no-banner", "--no-color", "--log-level", "error",
                            "--exit-code", str(GL_DETECTION),
                            "--report-format", "json", "--report-path", "-"],
                           input=blob, capture_output=True, encoding="utf-8", errors="replace", timeout=20)
        if r.returncode == GL_DETECTION:
            try:
                found = [f for f in json.loads(r.stdout) if accept(str(f.get("Secret", "")))]
                if not found:
                    return "", ""
                rule = found[0].get("RuleID", "gitleaks")
            except (ValueError, AttributeError, TypeError):
                rule = "gitleaks"
            return (rule if isinstance(rule, str) and re.fullmatch(r"[\w-]{1,100}", rule) else "gitleaks"), ""
        return "", "" if r.returncode == 0 else f"Gitleaks exited with status {r.returncode}"
    except (OSError, subprocess.SubprocessError):
        return "", "Gitleaks could not complete the scan"


def _unsigned_jwt(match):
    header = match[0].split('.', 1)[0]
    try:
        data = json.loads(base64.urlsafe_b64decode(header + '=' * (-len(header) % 4)))
        return isinstance(data, dict) and data.get('alg') == 'none'
    except (ValueError, UnicodeError):
        return False


_PREFIX = re.compile(r"^(?:AKIA|ASIA|gh[pousr]_|github_pat_|sk-ant-(?:api\d\d-)?|sk-(?:proj-)?|xox[abprs]-|[sr]k_live_|AIza)")
_FILLER = re.compile(r"[xX*0.]{8,}|[a-z]+(?:[-_][a-z]+){2,}")


def _placeholder(m):
    body = _PREFIX.sub("", m[0])
    return "[placeholder]" if _FILLER.fullmatch(body) or (m[0][:4] == "AKIA" and body.endswith("EXAMPLE")) else m[0]


def _ignore_fixtures(text):
    text = FIXTURE_MARKERS.sub('[placeholder]', text)
    for name in ("aws-key", "github-token", "anthropic-key", "openai-key", "slack-token", "stripe-key"):
        text = PACK[name].sub(_placeholder, text)
    return PACK['jwt'].sub(lambda m: '[unsigned JWT]' if _unsigned_jwt(m) else m[0], text)


def _mask_pem_headers(view):
    return PEM_HEADER.sub(lambda m: m[0] if PEM_PAYLOAD.match(view, m.end()) else '[PEM header]', view)


_PROSE = re.compile(r"[a-z]{12,}")


def scan(*texts):
    """Return a rule name if any text (or a de-obfuscated view) looks like a secret, else ''.
    Each text is de-obfuscated on its own so a neighbouring field can't glue onto it."""
    if not any(texts):
        return ""
    views, squeezed = set(), set()
    for t in texts:
        views |= variants(_ignore_fixtures(t), squeezed)
    strict = views - squeezed
    # A match that exists only once whitespace is deleted must not read like words run together.
    # shortcut: a real token that is space-split and has 12+ lowercase letters in a row slips past; rare by chance.
    real = lambda secret: not _PROSE.search(secret) or any(secret in view for view in strict)
    for view in views:
        for name, rx in PACK.items():
            if any(view in strict or real(m[0]) for m in rx.finditer(view)):
                return name
    hit, error = _gitleaks("\n".join(sorted(_mask_pem_headers(view) for view in views)), real)
    if error:
        print(f"secretguard: {error}; only built-in checks completed", file=sys.stderr)
    return hit


_RUNNERS = re.compile(r"\b(?:sh|bash|zsh|dash|ksh|python[\d.]*|node|nodejs|ruby|perl|php|source|eval|exec)\b")
_HEREDOC = re.compile(r"<<-?[ \t]*(['\"]?)(\w+)\1[^\n]*\n(.*?)\n[ \t]*\2[ \t]*(?=\n|$)", re.S)
_WRITE_TARGET = re.compile(r"(?:(?<!<)>>?|\btee(?:[ \t]+-a)?)[ \t]*[\"']?" + SENSITIVE.pattern)


def _inert(cmd):
    """Drop text that only writes or mentions a secrets file without reading it: heredoc bodies that are
    not run or expanded, write targets (`>> .env`), and echo/printf of plain text."""
    def heredoc(m):
        head = cmd[cmd.rfind("\n", 0, m.start()) + 1:m.start()]
        seg = re.split(r"[|;&(]", head)[-1].strip()
        writer = re.match(r"(?:cat|tee)\b", seg) and "|" not in m[0].split("\n", 1)[0]
        run = not writer or _RUNNERS.search(head) or "$(" in m[3] or "`" in m[3]
        return m[0] if run else cmd_marker
    cmd_marker = "<heredoc>"
    cmd = _HEREDOC.sub(heredoc, cmd)
    cmd = _WRITE_TARGET.sub("<write-target>", cmd)
    if re.match(r"\s*(?:echo|printf)\b", cmd) and not re.search(r"[`$|;&<]", cmd):
        return ""
    return cmd


_GLOB = re.compile(r"[\w./~$-]*[*?\[][\w./~$*?\[\]-]*")
_DOT_SECRETS = (".env", ".env.local", ".env.production", ".npmrc", ".netrc", ".pgpass", ".git-credentials", ".pypirc", ".envrc")


def _glob_hits_secret(view):
    for tok in _GLOB.findall(view):
        base = tok.rsplit("/", 1)[-1]
        names = _DOT_SECRETS if base.startswith(".") else ("id_rsa", "id_ed25519", "id_ecdsa") if ".ssh" in tok else ()
        if any(fnmatch.fnmatchcase(n, base) for n in names):
            return True
    return False


def _bash_mentions_sensitive(cmd, cwd):
    cmd = _inert(cmd)
    if any(_glob_hits_secret(view) for view in variants(cmd)):
        return True
    return any(sensitive_path(m.group(0), cwd) for view in variants(cmd) for m in SENSITIVE.finditer(view))


def _git_worktree(cwd, words):
    """Resolve `git -C <dir> ...` to the directory the Git command acts on.

    Returns ``(worktree_cwd, normalized_words)``. Other commands pass through
    unchanged so the existing Git checks keep their original behaviour.
    """
    if len(words) < 2 or words[0] != 'git':
        return cwd, words
    if words[1] == '-C' and len(words) >= 4:
        target, rest = words[2], words[3:]
    elif words[1].startswith('-C') and len(words[1]) > 2:
        target, rest = words[1][2:], words[2:]
    else:
        return cwd, words
    if not os.path.isabs(target):
        target = os.path.join(cwd or '.', target)
    return os.path.normpath(target), ['git', *rest]


def decide(ev):
    """Return (rule, why) to block, or None to allow."""
    event, tool = ev.get("hook_event_name", ""), ev.get("tool_name", "")
    if event == "UserPromptSubmit":
        hit = scan(ev.get("prompt", ""))
        return (hit, "your message contains a possible secret; remove it and use an env var or secret manager") if hit else None
    if event != "PreToolUse":
        return None
    ti = ev.get("tool_input") or {}
    path = str(ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or "")
    cwd = ev.get("cwd")
    if tool == "Grep" and (sensitive_path(path, cwd) or sensitive_path(str(ti.get("glob") or ""), cwd)):
        return "sensitive-file", f"searching {os.path.basename(path) or ti.get('glob')} would expose its secrets to the model"
    if tool in FILE_TOOLS:
        if sensitive_path(path, cwd):
            if tool == "Read":
                doc = env_guide(path, cwd)
                if doc and not scan(doc):
                    return None
                return "sensitive-file", f"reading {os.path.basename(path)} would expose its secrets to the model"
            return None  # writing a secrets file is normal; don't scan its content
    cmd = ti.get("command") if isinstance(ti.get("command"), str) else ""
    if cmd and tool in {"Bash", "PowerShell"}:
        segs = command_segments(cmd)
        if segs is None:  # pipes, substitutions, heredocs: judge the whole text
            segs = [shell_words(cmd)]
            risky = [] if safe_file_operation(segs[0], cwd) else [cmd]
        else:  # `a && b; c`: one harmless step must not taint the others
            risky = [shlex.join(s) for s in segs if not safe_file_operation(s, cwd)]
        if risky and _bash_mentions_sensitive("\n".join(risky), cwd):
            return "sensitive-file", "this command touches a secrets file (.env, ssh key, credentials); run it yourself instead"
        for words in segs:
            worktree, git_words = _git_worktree(cwd, words)
            if len(git_words) > 1 and git_words[0] == "git" and git_words[1] in {"add", "commit", "push"}:
                for filename, content in git_settings(worktree, git_words):
                    if content is None:
                        return "sensitive-file", f"this would record the secrets file {filename} in Git; ignore or unstage it"
                    hit = scan(content)
                    if hit:
                        return hit, f"Git settings file {filename} contains a possible secret"
    hit = scan(*_strings(ti))
    return (hit, "tool input contains a possible secret; use an env var or secret manager instead") if hit else None


def selftest(quiet):
    fake = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5"
    ok = bool(scan(f'x="{fake}"')) and decide({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                                "tool_input": {"command": "cat .env"}}) is not None
    if not ok:
        print("secretguard: SELF-TEST FAILED, the guard is NOT protecting you", file=sys.stderr)
        return 1
    if _exe():
        clean, error = _gitleaks("A clean SecretGuard health check.")
        fixture = "sk_test_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5"
        detected, fixture_error = _gitleaks(fixture) if not error else ("", "")
        if error or fixture_error or clean or not detected:
            print("secretguard: Gitleaks health check failed; only built-in checks are active", file=sys.stderr)
            return 1
        if not quiet:
            print("secretguard: ok (gitleaks + built-in checks)")
    elif not quiet:
        print("secretguard: ok (built-in checks only; run --setup to add gitleaks)")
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


def session_start(codex=False):
    """One-time setup, then a silent health check. Never blocks: the download runs in the background."""
    notice = ""
    if not _exe():
        marker = os.path.join(_data_dir(), "setup-failed")
        if os.environ.get("SECRETGUARD_NO_DOWNLOAD") == "1":
            notice = "secretguard: using built-in checks only (Gitleaks download is switched off)."
        elif os.path.exists(marker) and time.time() - os.path.getmtime(marker) < 86400:
            notice = "secretguard: using built-in checks only (Gitleaks setup failed)."
        else:
            kw = {"creationflags": 0x00000208} if os.name == "nt" else {"start_new_session": True}
            subprocess.Popen([sys.executable, os.path.abspath(__file__), "--setup", "--quiet"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
            notice = "secretguard: setting up Gitleaks in the background. Built-in checks are active."
    status = selftest(True)
    if status:
        notice = "secretguard: scanner health check failed. Run the self-test for details."
    if notice:
        print(json.dumps({"systemMessage": notice}) if codex else notice)
    return 0 if codex else status


def check_output(ev, codex):
    tool = ev.get("tool_name", "")
    response = ev.get("tool_response")
    mcp = tool.startswith("mcp__")
    if not codex and tool not in {"Bash", "PowerShell", "Read", "Grep", "WebFetch"} and not mcp:
        return
    source = _grep_secret_source(response, ev) if tool == "Grep" else ""
    if source:
        _withhold(tool, response, f"SecretGuard withheld a Grep result with lines from a secrets file ({source}). "
                  "Search again with a path or glob that leaves it out.", codex)
        return
    hit = scan(*_strings(response))
    if hit:
        _withhold(tool, response, f"SecretGuard withheld a tool result containing a possible secret ({hit}).", codex)


# The file each Grep content line came from: `path:N:`, `path-N-` (context) or `path:` (no line numbers).
_GREP_SOURCE = re.compile(r"^((?:[A-Za-z]:[\\/])?.+?)(?:[:-]\d+[:-]|:)", re.M)


def _grep_secret_source(response, ev):
    """Name of a secrets file whose lines are in a Grep result, else ''. File names alone are not secret."""
    cwd, path = ev.get("cwd"), (ev.get("tool_input") or {}).get("path")
    if (not isinstance(response, dict) or response.get("mode") in ("files_with_matches", "count")
            or (isinstance(path, str) and os.path.isfile(os.path.join(cwd or ".", path)))):
        return ""  # a single file has no path prefix on its lines, and its path was checked before the search
    content = response.get("content")
    names = set(_GREP_SOURCE.findall(content)) if isinstance(content, str) else set()
    for name in sorted(names):
        if sensitive_path(name.strip(), cwd):
            return name.replace("\\", "/").rsplit("/", 1)[-1]
    return ""


def _same_shape(value, reason):
    """Keep keys, numbers and enum-like words; every other string becomes the notice and lists are emptied."""
    if isinstance(value, dict):
        return {k: _same_shape(v, reason) for k, v in value.items()}
    if isinstance(value, list):
        return []
    if isinstance(value, str) and not re.fullmatch(r"[a-z_]{1,20}", value):
        return reason
    return value


def _withhold(tool, response, reason, codex):
    mcp = tool.startswith("mcp__")
    if codex:
        print(json.dumps({"decision": "block", "reason": reason}))
        return
    if mcp:
        key = "updatedMCPToolOutput"
        result = [{"type": "text", "text": reason}]
    elif tool == "Read":
        key = "updatedToolOutput"
        result = {"type": "text", "file": {"filePath": "[withheld]", "content": reason,
                                          "numLines": 1, "startLine": 1, "totalLines": 1}}
    elif tool in {"Bash", "PowerShell"}:
        key = "updatedToolOutput"
        result = {"stdout": reason, "stderr": "", "isImage": False,
                  "interrupted": bool(isinstance(response, dict) and response.get("interrupted"))}
    elif isinstance(response, dict):  # Grep, WebFetch: Claude Code ignores a replacement of another shape
        key = "updatedToolOutput"
        result = _same_shape(response, reason)
    else:
        # shortcut: another tool with a non-object result gets plain text, which Claude Code may ignore;
        # give it its own shape here if such a tool is ever hooked.
        key = "updatedToolOutput"
        result = reason
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", key: result}}))


def main():
    if os.environ.get("SECRETGUARD_OFF") == "1" and "--selftest" not in sys.argv and "--setup" not in sys.argv:
        sys.exit(0)
    if "--session-start" in sys.argv:
        sys.exit(session_start("--codex" in sys.argv))
    if "--setup" in sys.argv:
        sys.exit(setup("--quiet" in sys.argv))
    if "--selftest" in sys.argv:
        sys.exit(selftest("--quiet" in sys.argv))
    raw = sys.stdin.buffer.read()
    try:
        ev = json.loads(raw)
        if ev.get("hook_event_name") == "PostToolUse":
            check_output(ev, "--codex" in sys.argv)
            return
        res = decide(ev)
    except Exception:
        # Fail closed: an unchecked call or result could carry a secret.
        if b'"PostToolUse"' in raw:
            m = re.search(rb'"tool_name"\s*:\s*"([^"]{1,200})"', raw)
            tool = m[1].decode("utf-8", "replace") if m else ""
            _withhold(tool, None, "SecretGuard could not check this tool result, so it was withheld.", "--codex" in sys.argv)
            return
        print("secretguard: internal error; blocked to be safe", file=sys.stderr)
        sys.exit(2)
    if res:
        print(f"secretguard blocked this ({res[0]}): {res[1]}. Set SECRETGUARD_OFF=1 to bypass deliberately.", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
