"""Only synthetic local indexes are used. Run with python -I -B."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import handover
from inventory import Layout


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    return path


def organization(root, account="private-account", org="private-org"):
    return root / "claude-code-sessions" / account / org


def index(org, name, sid, **changes):
    row = dict(cliSessionId=sid, sessionId="local_" + name, isArchived=False,
               completedTurns=3, title="private-title")
    row.update(changes)
    return put(org / ("local_" + name + ".json"), row)


class HandoverTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "private-home 工作"
        self.home.mkdir()
        self.layout = Layout(self.home, "macos", {})
        self.desktop = self.layout.roots["mac-desktop"][1]
        self.gateway = self.layout.roots["mac-gateway"][1]
        self.org = organization(self.desktop)

    def report(self, layout=None):
        data = handover.report(layout or self.layout)
        dumped = json.dumps(data, ensure_ascii=False)
        self.assertNotIn("private", dumped)
        self.assertNotIn(str(self.home), dumped)
        self.assertEqual(data["mode"], "read-only")
        return data

    def group(self):
        return self.report()["profiles"]["mac-desktop"]["organizations"]["A1-O1"]

    def test_read_only_scope_and_redaction(self):
        cwd = self.home / "private-research"
        cwd.mkdir()
        row = index(self.org, "private-index", "private-id", cwd=str(cwd),
                    scheduledTaskId="private-task", permissionMode="private-mode",
                    sessionPermissionUpdates=[{"reason": "private-grant"}],
                    bufferedMessages=[{"body": "private-body"}])
        config = put(self.desktop / "claude_desktop_config.json", {
            "preferences": {"epitaxyPrefs": {"dframe-code-sections": {"private-id": 23}}},
            "mcpServers": {"private-server": {"env": {"token": "private-token"}}}})
        put(self.org / "scheduled-tasks.json", b"private-task-content")
        put(self.org / "extra.json", b"private-extra")
        put(self.desktop / "config.json", b"private-account")
        put(self.home / ".claude/projects/project/private-id.jsonl", b"private-conversation")
        put(self.home / ".claude/.credentials.json", b"private-credential")

        def baseline():
            return {p: (p.read_bytes(), p.stat().st_mtime_ns)
                    for p in self.home.rglob("*") if p.is_file()}

        before = baseline()
        real_open, real_loads = os.open, json.loads
        opened = set()

        def checked_open(path, flags):
            self.assertIn(path, (row, config))
            self.assertFalse(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC))
            opened.add(path)
            return real_open(path, flags)

        def checked_loads(value):
            for token in ("private-token", "private-body", "private-title", "private-task",
                          "private-mode", "private-grant", "private-server"):
                self.assertNotIn(token, value)
            return real_loads(value)

        with patch.object(os, "open", checked_open), patch.object(json, "loads", checked_loads):
            profile = self.report()["profiles"]["mac-desktop"]
        self.assertEqual(opened, {config, row})
        self.assertEqual(before, baseline())
        self.assertEqual(profile["sidebar"], {"dframe-code-sections": "present",
                                             "dframe-group-scopes": "absent"})
        group = profile["organizations"]["A1-O1"]
        for field in ("permission_modes", "permission_refs", "task_refs", "indexes"):
            self.assertEqual(group[field], 1)
        self.assertEqual(group["task_file"], "present")
        self.assertEqual(group["cwd"]["present"], 1)

    def test_comparison_across_accounts_and_roots(self):
        alt = organization(self.desktop, "private-second")
        gateway = organization(self.gateway)
        index(self.org, "private-one", "private-first", cwd=str(self.home))
        index(self.org, "private-two", "private-second", cwd=str(self.home))
        index(self.org, "private-two-copy", "private-second", cwd=str(self.home))
        index(alt, "private-three", "private-first", cwd=str(self.home))
        index(gateway, "private-four", "private-first", cwd=str(self.home / "private-missing"),
              completedTurns=7, isArchived=True)
        index(gateway, "private-five", "private-third")
        data = self.report()
        comp = data["comparison"]
        self.assertEqual(comp["status"], "complete")
        self.assertEqual(comp["unique_sessions"], 3)
        for key in ("shared_sessions", "shared_between_roots", "different_sessions",
                    "turn_differences", "cwd_differences", "archive_differences"):
            self.assertEqual(comp[key], 1)
        self.assertEqual(comp["partially_comparable"], 0)
        desktop = data["profiles"]["mac-desktop"]
        self.assertEqual(desktop["accounts"], 2)
        self.assertEqual(desktop["missing_from_union"], 1)
        self.assertEqual(desktop["organizations"]["A1-O1"]["duplicate_indexes"], 1)
        self.assertEqual(desktop["organizations"]["A2-O1"]["missing_from_union"], 2)
        self.assertEqual(data["profiles"]["mac-gateway"]["organizations"]["A1-O1"]["cwd"],
                         {"present": 0, "missing": 1, "unknown": 0, "unset": 1})

    def test_archive_consistency_and_unknown_format(self):
        index(self.org, "private-one", "private-first", isArchived=True)
        archive = self.org / "archived-sessions.idx"
        self.assertEqual(self.group()["archive"]["status"], "absent")
        put(archive, {"v": 1, "archived": ["local_private-one"]})
        self.assertEqual(self.group()["archive"]["status"], "consistent")
        put(archive, {"v": 1, "archived": ["local_other"] * 2})
        self.assertEqual(self.group()["archive"], {"status": "mismatch", "duplicates": 1,
                                                   "unlisted": 1, "stale": 1})
        for value in (b"invalid", {"v": 1, "archived": ["invalid"]},
                      {"v": 2, "archived": []}, {"v": True, "archived": []}):
            put(archive, value)
            self.assertEqual(self.group()["archive"]["status"], "unknown")

    def test_missing_metadata_is_not_a_difference(self):
        index(self.org, "private-one", "private-common", permissionMode="",
              scheduledTaskId=None, sessionPermissionUpdates=[], isArchived=None,
              completedTurns=None, cwd=None)
        index(organization(self.gateway), "private-two", "private-common", isArchived=True,
              completedTurns=9, cwd=str(self.home))
        put(self.desktop / "claude_desktop_config.json", {
            "preferences": {"epitaxyPrefs": {"dframe-group-scopes": {"items": []}}}})
        data = self.report()
        self.assertEqual(data["comparison"]["different_sessions"], 0)
        self.assertEqual(data["comparison"]["partially_comparable"], 1)
        profile = data["profiles"]["mac-desktop"]
        self.assertEqual(profile["sidebar"]["dframe-group-scopes"], "present")
        group = profile["organizations"]["A1-O1"]
        self.assertEqual(group["archive_flag_unknown"], 1)
        for key in ("permission_modes", "permission_refs", "task_refs"):
            self.assertEqual(group[key], 0)

    def test_malformed_files_and_incomplete_comparison(self):
        index(self.org, "private-good", "private-valid")
        index(self.org, "private-bad", "", sessionId="wrong")
        put(self.org / "local_broken.json", b'{"cliSessionId":"x", "message":[1,]}')
        put(self.org / "local_bad.json", b'{"cliSessionId":"xx","cliSessionId":"y"}')
        put(self.org / "local_invalid.json", b'{"cliSessionId":"x"} trailing')
        with (self.org / "local_large.json").open("wb") as f:
            f.truncate(16 * 1024**2 + 1)
        put(self.org / "archived-sessions.idx", {"v": 1, "archived": []})
        put(self.desktop / "claude_desktop_config.json", {"preferences": []})
        result = self.report()
        profile = result["profiles"]["mac-desktop"]
        self.assertEqual(result["comparison"]["status"], "partial")
        self.assertIsNone(profile["missing_from_union"])
        self.assertEqual(profile["unreadable"], 5)
        self.assertEqual(profile["unique_sessions"], 1)
        self.assertEqual(profile["sidebar"]["dframe-code-sections"], "unknown")
        self.assertEqual(self.group()["archive"]["status"], "unknown")

    def test_outside_and_network_cwd_never_probed(self):
        for i, cwd in enumerate((str(self.home.parent / "private-outside"),
                                 str(self.home / ".." / "private-outside"), "/Volumes/External",
                                 "//example/share", r"\\server\directory", "relative",
                                 "ssh://test", "bad\0name")):
            index(self.org, str(i), "private-" + str(i), cwd=cwd)
        index(self.org, "remote", "private-remote", cwd=str(self.home), sshConfig={"key": True})
        original = Path.lstat

        def checked(path):
            if path not in self.home.parents:
                self.assertTrue(path.is_relative_to(self.home))
                self.assertNotIn("..", path.parts)
            return original(path)

        with patch.object(Path, "lstat", checked):
            self.assertEqual(self.group()["cwd"]["unknown"], 9)

    def test_link_skips(self):
        index(self.org, "good", "private-normal", cwd=str(self.home / "private-link" / "sub"))
        outside = put(self.home.parent / "private-target", b'{"cliSessionId":"other"}')
        try:
            (self.home / "private-link").symlink_to(self.home.parent, target_is_directory=True)
            (self.org / "local_link.json").symlink_to(outside)
            os.link(outside, self.org / "local_hard.json")
            self.gateway.symlink_to(self.desktop, target_is_directory=True)
        except OSError:
            self.skipTest("Links unavailable on this test filesystem")
        data = self.report()
        self.assertEqual(data["profiles"]["mac-gateway"]["status"], "unknown")
        self.assertEqual(self.group()["cwd"]["unknown"], 1)
        self.assertEqual(self.group()["unreadable"], 2)
        self.assertEqual(data["comparison"]["unique_sessions"], 1)

    def test_windows_layout(self):
        env = {"APPDATA": str(self.home / "AppData/Roaming"),
               "LOCALAPPDATA": str(self.home / "AppData/Local")}
        layout = Layout(self.home, "windows", env)
        for kind, root in layout.roots.values():
            if kind != "cli":
                index(organization(root), "private-win", "private-win")
        data = self.report(layout)
        self.assertEqual(set(data["profiles"]), set(layout.roots) - {"cli"})
        self.assertIn("msix-roaming-gateway", data["profiles"])
        self.assertEqual(data["comparison"]["unique_sessions"], 1)
        self.assertEqual(data["comparison"]["partially_comparable"], 1)
        self.assertEqual(data["comparison"]["status"], "complete")
        self.assertEqual(self.report(Layout(self.home, "windows", {}))["comparison"]["status"],
                         "partial")


if __name__ == "__main__":
    unittest.main()
