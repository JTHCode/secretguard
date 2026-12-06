"""Conservative file and Git policy for the hook's pre-execution checks."""
from pathlib import Path
import re
import shlex
import stat
import subprocess


SENSITIVE = re.compile(
    r"(?<![\w.-])(?:[\w./~$-]*/)?(?:\.env(?:\.[\w.-]+)?|\.npmrc|\.netrc|\.pgpass|"
    r"id_(?:rsa|ed25519|ecdsa|dsa)[\w-]*(?:\.pub)?|\.aws/credentials|\.envrc|\.git-credentials|\.pypirc|"
    r"\.kube/config|\.docker/config\.json|[\w.-]+\.(?:pem|key|p12|pfx|tfstate))(?![\w-])",
    re.I,
)
SAMPLE = re.compile(r"\.(?:example|sample|template|dist|defaults|schema)$", re.I)
PUBLIC_SSH = re.compile(r"id_(?:rsa|ed25519|ecdsa|dsa)\.pub", re.I)
SETTINGS = re.compile(r"(?:\.claude/settings[^/]*\.json|\.codex/[^/]+\.(?:json|toml)|\.mcp\.json)")


def _private_pem(path):
    """A .pem is secret if it holds a private key; missing, unreadable, special or huge files count as secret."""
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 512 * 1024:
            return True
        with path.open('rb') as file:
            return b'PRIVATE KEY' in file.read()
    except OSError:
        return True


def sensitive_path(value, cwd=None):
    if not value:
        return False
    path = re.sub(r'(?<=[^/:]):[^/]*$', '', value.replace('\\', '/').rstrip('/')).rstrip(' .')  # Windows: .env::$DATA, '.env.', '.env '
    name = path.rsplit('/', 1)[-1]
    low = name.lower()
    if path.lower().rsplit('/', 2)[-2:-1] == ['.ssh'] and not low.endswith('.pub') and not re.match(r'(?:known_hosts|authorized_keys|config)', low):
        return True
    if (low.startswith('.env') or re.fullmatch(r'[\w-]+\.env', low)) and not SAMPLE.search(low) and low != '.env.md':
        return True
    if re.search(r'(?:^|/)\.(?:aws/credentials|kube/config|docker/config\.json)$', path.lower()):
        return True
    if not SENSITIVE.fullmatch(name) or SAMPLE.search(name) or PUBLIC_SSH.fullmatch(name):
        return False
    if low.endswith('.pem'):
        return _private_pem(Path(cwd or '.') / path)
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


def command_segments(command):
    """Split `a && b || c; d` into word lists. None when the command has pipes, substitutions or other syntax."""
    if re.search(r"[\n\r`$<]", command):
        return None
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=';&|')
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        return None
    segs, cur, skip = [], [], False
    for tok in tokens:
        if skip:
            skip = False
            continue
        m = re.fullmatch(r'[0-9]?>>?(.*)', tok)
        if m:  # output redirection: the target is written, not read
            skip = not m[1]
            continue
        if tok in ('&&', '||', ';'):
            segs.append(cur); cur = []
        elif tok in ('&', '|') or set(tok) <= set(';&|'):
            return None
        else:
            cur.append(tok)
    return [s for s in segs + [cur] if s]


# Commands that use, move or delete a secrets file without printing its contents.
NO_READ = {'chmod', 'chown', 'rm', 'ssh-add', 'ssh-keygen', 'mkcert', 'touch', 'stat', 'ls', 'test', '[', 'wc'}
CONSUMES = re.compile(r'--?(?:env-file|keyout|key-file|cert-file|i|out)(?:=|$)')


def _literal_paths(words):
    return bool(words) and all(word and not word.startswith('-') and not re.search(r'[*?\[\]~]', word)
                               for word in words)


def safe_file_operation(words, cwd):
    if not words:
        return False
    command, *args = words

    # Git accepts -C <dir> and -C<dir> before its subcommand.
    # Skip these global options so the existing safe-command checks
    # also recognize Git commands executed from another directory.
    if command == 'git':
        while args:
            if args[0] == '-C' and len(args) >= 2:
                args = args[2:]
            elif args[0].startswith('-C') and len(args[0]) > 2:
                args = args[1:]
            else:
                break

    if command in NO_READ and (command != 'wc' or args[:1] in (['-l'], ['-c'])):
        return True
    if command in {'grep', 'rg'}:
        rest = [a for a in args if not a.startswith('-')]
        # Recursive search, pattern files and globs can reach a secrets file the words don't name.
        if not any(a in ('-r', '-R', '--hidden', '-u', '-uu', '--file') or re.match(r'-[^-]*[rRf]|-g|--i?glob', a)
                   for a in args):
            return len(rest) >= 2 and not any(sensitive_path(p, cwd) for p in rest[1:])
    if command == 'git' and args[:1] == ['commit']:
        args = [a for i, a in enumerate(args) if a not in ('-m', '--message') and (i == 0 or args[i - 1] not in ('-m', '--message'))]
        return _literal_paths(args[1:]) or not args[1:]
    if command == 'git' and args[:1] in (['rm'], ['check-ignore'], ['ls-files']):
        return True
    if command == 'git' and args[:1] == ['log']:  # names and messages only, never file contents
        return not any(re.match(r'-p$|-u$|--patch|-L|--word-diff', a) for a in args)
    if any(CONSUMES.match(a) for a in args):  # the program loads the file itself: --env-file .env, -i key
        consumed = {b for a, b in zip(args, args[1:]) if CONSUMES.fullmatch(a)}
        consumed |= {a.split('=', 1)[1] for a in args if CONSUMES.match(a) and '=' in a}
        return not any(sensitive_path(a, cwd) for a in args if a not in consumed and not a.startswith('-'))
    if command == 'cp':
        return len(args) == 2 and _literal_paths(args) and not sensitive_path(args[0], cwd)
    if command == 'find':
        return (len(args) == 4 and args[1] == '-name' and args[3] == '-print'
                and _literal_paths(args[:1]) and not sensitive_path(args[0], cwd))
    if command == 'rg' and len(args) >= 4 and args[0] == '--glob' and args[1].startswith('!') \
            and not args[2].startswith('-'):
        return _literal_paths(args[3:]) and not any(sensitive_path(path, cwd) for path in args[3:])
    if command == 'git' and args[:3] == ['diff', '--name-only', '--']:
        return _literal_paths(args[3:])
    return False


def _git(cwd, *args):
    try:
        return subprocess.check_output(['git', *args], cwd=cwd, stderr=subprocess.DEVNULL,
                                       timeout=5).decode('utf-8', errors='replace')
    except (OSError, subprocess.SubprocessError):
        return None


def git_settings(cwd, words):
    """Yield (name, settings content) from the worktree, index or HEAD affected by the action,
    and (name, None) for a secrets file that the add or commit would record."""
    action = words[1]
    root = _git(cwd, 'rev-parse', '--show-toplevel')
    if not root:
        return
    root = root.rstrip('\r\n')
    commit_all = action == 'commit' and any(arg in {'-a', '--all', '-am', '-ma'} for arg in words[2:])
    if action == 'add':
        args = [a for a in words[2:] if a not in ('--', '-A', '--all', '-u', '--update')] or [root]
        if not _literal_paths(args):
            return
        paths = _git(cwd, 'ls-files', '--modified', '--others', '--exclude-standard', '--full-name', '-z', '--', *args)
    elif action == 'commit':
        paths = _git(root, 'diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z', '--')
        if commit_all:
            paths = (paths or '') + (_git(root, 'diff', 'HEAD', '--name-only', '--diff-filter=ACMR', '-z', '--') or '')
    else:
        paths = _git(root, 'ls-tree', '-r', '--name-only', '-z', 'HEAD')
    for name in sorted(set((paths or '').split('\0'))):
        if action != 'push' and name and (Path(root) / name).exists() and sensitive_path(name, root):
            yield name, None
            continue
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
