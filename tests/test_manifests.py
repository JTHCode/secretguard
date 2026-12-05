"""Manifest/hook consistency checks (issue #4).

Standard library only; no host client (Claude Code or Codex) is needed.
"""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse", "SessionStart")


def _load(relative):
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


class ManifestConsistencyTest(unittest.TestCase):
    def setUp(self):
        self.claude = _load(".claude-plugin/plugin.json")
        self.codex = _load(".codex-plugin/plugin.json")
        self.claude_hooks = _load("hooks/hooks.json")
        self.codex_hooks = _load("hooks/codex.json")

    def test_manifests_share_name_and_version(self):
        self.assertEqual(self.claude["name"], self.codex["name"])
        self.assertEqual(self.claude["version"], self.codex["version"])
        self.assertTrue(re.fullmatch(r"\d+\.\d+\.\d+", self.claude["version"]))

    def test_marketplace_entry_matches_plugin(self):
        marketplace = _load(".claude-plugin/marketplace.json")
        entries = [
            entry for entry in marketplace["plugins"]
            if entry.get("name") == self.claude["name"]
        ]
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["version"], self.claude["version"])
        self.assertEqual((ROOT / entry["source"]).resolve(), ROOT)

    def test_referenced_local_files_exist(self):
        references = [self.claude["icon"], self.codex["hooks"]]
        for reference in references:
            with self.subTest(reference=reference):
                self.assertTrue((ROOT / reference).resolve().is_file())

    def test_hook_events_and_commands_are_well_formed(self):
        for label, config in (("claude", self.claude_hooks), ("codex", self.codex_hooks)):
            with self.subTest(manifest=label):
                hooks = config["hooks"]
                self.assertTrue(set(EVENTS).issubset(hooks))
                for event in EVENTS:
                    groups = hooks[event]
                    self.assertIsInstance(groups, list)
                    self.assertTrue(groups)
                    for group in groups:
                        for hook in group["hooks"]:
                            self.assertEqual(hook["type"], "command")
                            self.assertIsInstance(hook["timeout"], int)
                            self.assertGreater(hook["timeout"], 0)
                            self.assertTrue(hook["command"])

    def test_hook_commands_reference_existing_scripts(self):
        for label, config in (("claude", self.claude_hooks), ("codex", self.codex_hooks)):
            for event, groups in config["hooks"].items():
                for group in groups:
                    for hook in group["hooks"]:
                        for command in (hook["command"], hook.get("command_windows", "")):
                            for script in re.findall(r"scripts/[\w./-]+\.(?:sh|py)", command):
                                with self.subTest(manifest=label, event=event, script=script):
                                    self.assertTrue((ROOT / script).is_file())


if __name__ == "__main__":
    unittest.main()
