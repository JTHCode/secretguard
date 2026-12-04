import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from fuzz import fake_secrets


@unittest.skipUnless(os.name == "nt", "Windows PowerShell hook launcher")
class WindowsHookTests(unittest.TestCase):
    def test_blocking_hooks_preserve_exit_codes(self):
        hooks = json.loads((ROOT / "hooks" / "codex.json").read_text(encoding="utf-8"))["hooks"]
        env = {**os.environ, "PLUGIN_ROOT": str(ROOT)}
        fixture = fake_secrets(random.Random(1))["github"]

        shells = [shell for name in ("powershell.exe", "pwsh.exe") if (shell := shutil.which(name))]
        self.assertTrue(shells, "PowerShell is required to exercise the Windows hook launcher")
        for shell in shells:
            for message, expected in (("ordinary diagnostic text", 0), (fixture, 2)):
                events = {
                    "UserPromptSubmit": {"prompt": message},
                    "PreToolUse": {"tool_name": "Bash", "tool_input": {"command": message}},
                }
                for name, fields in events.items():
                    with self.subTest(shell=Path(shell).name, event=name, expected=expected):
                        launcher = hooks[name][0]["hooks"][0]["command_windows"]
                        result = subprocess.run(
                            [shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", launcher],
                            input=json.dumps({"hook_event_name": name, "cwd": str(ROOT), **fields}),
                            capture_output=True,
                            text=True,
                            cwd=ROOT,
                            env=env,
                            timeout=30,
                        )
                        self.assertEqual(result.returncode, expected, result.stderr)
                        if expected == 2:
                            self.assertIn("github-token", result.stderr)
