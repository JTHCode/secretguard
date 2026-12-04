import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import guard
from fuzz import BENIGN


TOKEN = 'ghp_' + 'A1b2C3d4' * 5


class GuardTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.cwd = Path(directory.name)

    def tool(self, name, **input):
        return guard.decide({'hook_event_name': 'PreToolUse', 'tool_name': name,
                             'tool_input': input, 'cwd': str(self.cwd)})

    def test_bundled_benign_fixtures(self):
        for name, tool, args in BENIGN:
            with self.subTest(name=name):
                self.assertIsNone(self.tool(tool, **args))

    def test_benign_shell(self):
        certificate = self.cwd / 'public.pem'
        certificate.write_text('-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----\n')
        cases = [
            'stat .env', 'test -f .env', 'ls -l .env', 'git check-ignore .env',
            'git diff --name-only -- .env', "rg --glob '!.env' TODO .", "rg --fixed-strings '.env' docs",
            'git log --oneline -- .env', 'cp .env.example .env', 'touch .env',
            'cp public.pem dist/', 'ls public.pem', 'git status', "find docs -name '*.pem' -print",
            'cat .env.example', 'cat > app.js <<EOF\nrequire("dotenv").config({ path: ".env" })\nEOF',
            'echo .env >> .gitignore', 'echo API_KEY=abc >> .env',
        ]
        for command in cases:
            with self.subTest(command=command):
                self.assertIsNone(self.tool('Bash', command=command))

    def test_file_access(self):
        (self.cwd / 'ca-bundle.pem').write_text('-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----\n')
        (self.cwd / '.env.md').write_text('# Environment configuration\nRead the setup guide for details.\n')
        for path in ['id_ed25519.pub', 'id_rsa.pub', '.env.EXAMPLE', 'ca-bundle.pem', '.env.md', 'docs/.env/reference.md']:
            with self.subTest(path=path):
                self.assertIsNone(self.tool('Read', file_path=path))
        for path in ['.env', r'C:\demo project\.env.local', 'id_ed25519', 'unknown.pem']:
            with self.subTest(path=path):
                self.assertEqual('sensitive-file', self.tool('Read', file_path=path)[0])
        self.assertEqual('sensitive-file', self.tool('Bash', command='cat .env')[0])

    def test_documentation_and_literal_secrets(self):
        benign = ['Document this header: -----BEGIN PRIVATE KEY-----', '-----BEGIN OPENSSH PRIVATE KEY-----',
                  'ghp_' + 'X' * 36, 'sk-' + 'A' * 32,
                  'eyJhbGciOiJub25lIn0.eyJzdWIiOiJkZW1vIn0.ZmFrZXNpZw']
        for text in benign:
            with self.subTest(text=text):
                self.assertIsNone(guard.decide({'hook_event_name': 'UserPromptSubmit', 'prompt': text}))
                self.assertIsNone(self.tool('Edit', file_path='guide.md', new_string=text))
                self.assertIsNone(self.tool('apply_patch', command='*** Begin Patch\n+' + text + '\n*** End Patch'))
        self.assertEqual('github-token', self.tool('Write', file_path='app.py', content=TOKEN)[0])
        self.assertEqual('private-key', guard.scan('-----BEGIN PRIVATE KEY-----\nQUJDREVGQUJDREVGQUJDREVG\n'))

    def test_git_reads_the_selected_content(self):
        def git(*args):
            subprocess.run(['git', *args], cwd=self.cwd, check=True, capture_output=True)

        git('init', '-q')
        settings = self.cwd / '.claude' / 'settings.local.json'
        settings.parent.mkdir()
        settings.write_text(json.dumps({'fixture': TOKEN}))
        (self.cwd / 'app.py').write_text('print("hello")\n')
        git('add', 'app.py')
        for command in ['git add app.py', 'git commit -m docs', "echo 'Use git add app.py'"]:
            with self.subTest(command=command):
                self.assertIsNone(self.tool('Bash', command=command))
        self.assertEqual('github-token', self.tool('Bash', command='git add .claude/settings.local.json')[0])
        git('add', '.claude/settings.local.json')
        settings.write_text('{}')
        self.assertEqual('github-token', self.tool('Bash', command='git commit -m docs')[0])

    def test_output_contracts(self):
        for codex in [False, True]:
            with self.subTest(codex=codex), contextlib.redirect_stdout(io.StringIO()) as output:
                guard.check_output({'tool_name': 'Bash', 'tool_response': {'stdout': TOKEN, 'stderr': ''}}, codex)
                result = json.loads(output.getvalue())
                self.assertNotIn(TOKEN, output.getvalue())
                if codex:
                    self.assertEqual('block', result['decision'])
                else:
                    self.assertIn('withheld', result['hookSpecificOutput']['updatedToolOutput']['stdout'])
        for tool, response, key in [
            ('Read', {'type': 'text', 'file': {'content': TOKEN}}, 'updatedToolOutput'),
            ('mcp__test__sample', [{'type': 'text', 'text': TOKEN}], 'updatedMCPToolOutput'),
        ]:
            with self.subTest(tool=tool), contextlib.redirect_stdout(io.StringIO()) as output:
                guard.check_output({'tool_name': tool, 'tool_response': response}, False)
                self.assertNotIn(TOKEN, output.getvalue())
                self.assertIn(key, json.loads(output.getvalue())['hookSpecificOutput'])

    def test_scanner_health_and_errors(self):
        with patch.object(guard, '_exe', return_value=None):
            self.assertEqual(0, guard.selftest(True))
        if not guard._exe():
            self.skipTest('Gitleaks is not installed')
        self.assertEqual(0, guard.selftest(True))
        config = self.cwd / 'invalid.toml'
        config.write_text('title = ]\n')
        with patch.dict(os.environ, {'GITLEAKS_CONFIG': str(config)}), contextlib.redirect_stderr(io.StringIO()) as error:
            self.assertEqual('', guard.scan('A clean sentence.'))
            self.assertEqual(1, guard.selftest(True))
            self.assertIn('only built-in checks', error.getvalue())


if __name__ == '__main__':
    unittest.main()
