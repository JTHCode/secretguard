"""Conservative file and Git policy for the hook's pre-execution checks."""
from pathlib import Path
import re
import shlex
import stat
import subprocess


SENSITIVE = re.compile(
    r"(?<![\w.-])(?:[\w./~$-]*/)?(?:\.env(?:\.[\w.-]+)?|\.npmrc|\.netrc|\.pgpass|"
    r"id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?|\.aws/credentials|[\w.-]+\.(?:pem|p12|pfx))(?![\w-])",
    re.I,
)
SAMPLE = re.compile(r"\.(?:example|sample|template|dist)$", re.I)
PUBLIC_SSH = re.compile(r"id_(?:rsa|ed25519|ecdsa|dsa)\.pub", re.I)
PUBLIC_PEM = re.compile(
    rb"\s*(?:-----BEGIN (CERTIFICATE|PUBLIC KEY)-----\r?\n"
    rb"(?:[A-Za-z0-9+/=]{1,80}\r?\n)+-----END \1-----\s*)+"
)
SETTINGS = re.compile(r"(?:\.claude/settings[^/]*\.json|\.codex/[^/]+\.(?:json|toml)|\.mcp\.json)")


def _public_pem(path):
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            return False
        with path.open('rb') as file:
            return bool(PUBLIC_PEM.fullmatch(file.read(512 * 1024 + 1)))
    except OSError:
        return False


def sensitive_path(value, cwd=None):
    if not value:
        return False
    path = value.replace('\\', '/').rstrip('/')
    name = path.rsplit('/', 1)[-1]
    if path.lower().endswith('/.aws/credentials') or path.lower() == '.aws/credentials':
        return True
    if not SENSITIVE.fullmatch(name) or SAMPLE.search(name) or PUBLIC_SSH.fullmatch(name):
        return False
    if name.lower().endswith('.pem'):
        return not _public_pem(Path(cwd or '.') / path)
    return True


def env_guide(path, cwd):
    """Return bounded Markdown for the caller to scan before opening an env guide."""
    if path.replace('\\', '/').rsplit('/', 1)[-1].lower() != '.env.md':
        return None
    try:
        file = Path(cwd or '.') / path
        if not stat.S_ISREG(file.stat().st_mode):
            return None
        with file.open(encoding='utf-8') as stream:
            text = stream.read(65537)
        if len(text) <= 65536 and re.match(r'^#{1,6} \S', text) and not re.search(r'(?m)^\s*[A-Z_][A-Z_0-9]*=', text):
            return text
    except (OSError, UnicodeError):
        pass
    return None


def shell_words(command):
    # Functions, expansions, redirections, pipelines and multi-command scripts use the
    # conservative scan in guard.py. Only literal, simple commands qualify here.
    if re.search(r"[\n\r|;&<>`$%\\]", command):
        return []
    try:
        return shlex.split(command)
    except ValueError:
        return []


def _literal_paths(words):
    return bool(words) and all(word and not word.startswith('-') and not re.search(r'[*?\[\]~]', word)
                               for word in words)


def safe_file_operation(words, cwd):
    if not words:
        return False
    command, *args = words
    if command in {'stat', 'touch', 'ls'}:
        if command == 'ls' and args[:1] == ['-l']:
            args = args[1:]
        return _literal_paths(args)
    if command == 'test':
        return len(args) == 2 and args[0] == '-f' and _literal_paths(args[1:])
    if command == 'cp':
        return len(args) == 2 and _literal_paths(args) and not sensitive_path(args[0], cwd)
    if command == 'find':
        return (len(args) == 4 and args[1] == '-name' and args[3] == '-print'
                and _literal_paths(args[:1]) and not sensitive_path(args[0], cwd))
    if command == 'rg' and len(args) >= 3:
        if args[0] == '--fixed-strings' and not args[1].startswith('-'):
            return _literal_paths(args[2:]) and not any(sensitive_path(path, cwd) for path in args[2:])
        if (len(args) >= 4 and args[0] == '--glob' and args[1].startswith('!')
                and not args[2].startswith('-')):
            return _literal_paths(args[3:]) and not any(sensitive_path(path, cwd) for path in args[3:])
    if command == 'git':
        for prefix in (['check-ignore'], ['diff', '--name-only', '--'], ['log', '--oneline', '--']):
            if args[:len(prefix)] == prefix and _literal_paths(args[len(prefix):]):
                return True
    return False


def _git(cwd, *args):
    try:
        return subprocess.check_output(['git', *args], cwd=cwd, stderr=subprocess.DEVNULL,
                                       timeout=5).decode('utf-8', errors='replace')
    except (OSError, subprocess.SubprocessError):
        return None


def git_settings(cwd, words):
    """Yield settings content from the worktree, index or HEAD affected by the action."""
    action = words[1]
    root = _git(cwd, 'rev-parse', '--show-toplevel')
    if not root:
        return
    root = root.rstrip('\r\n')
    commit_all = action == 'commit' and any(arg in {'-a', '--all', '-am', '-ma'} for arg in words[2:])
    if action == 'add':
        args = words[2:]
        if args[:1] == ['--']:
            args = args[1:]
        if args in (['-A'], ['--all']):
            args = [root]
        if not _literal_paths(args):
            return
        paths = _git(cwd, 'ls-files', '--cached', '--others', '--exclude-standard', '--full-name', '-z', '--', *args)
    elif action == 'commit':
        paths = _git(root, 'diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z', '--')
        if commit_all:
            paths = (paths or '') + (_git(root, 'diff', 'HEAD', '--name-only', '--diff-filter=ACMR', '-z', '--') or '')
    else:
        paths = _git(root, 'ls-tree', '-r', '--name-only', '-z', 'HEAD')
    for name in sorted(set((paths or '').split('\0'))):
        if not SETTINGS.fullmatch(name):
            continue
        if action == 'add' or commit_all:
            try:
                content = (Path(root) / name).read_text(encoding='utf-8', errors='replace')
            except OSError:
                continue
        else:
            revision = ':' if action == 'commit' else 'HEAD:'
            content = _git(root, 'show', revision + name)
        if content:
            yield name, content
