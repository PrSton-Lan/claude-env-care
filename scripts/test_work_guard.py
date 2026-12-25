"""Fixture-only checks for the protection summary. Run with python -I -B."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import inventory
import work_guard as guard


def _put(path, data=b"work"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class WorkGuardTests(unittest.TestCase):
    def test_explicit_paper_project(self):
        folder = self.home / "Documents" / "论文"
        pdf = _put(folder / "example.pdf", b"work")
        _put(folder / ".env", b"never")
        snap = guard.project_snapshot(self.mac, folder)
        self.assertEqual(snap["files"], 1)
        self.assertEqual(snap["excluded"], 1)
        self.assertEqual(snap, guard.project_snapshot(self.mac, folder, snap["sha256"]))
        pdf.write_bytes(b"edit")
        with self.assertRaises(inventory.Stop):
            guard.project_snapshot(self.mac, folder, snap["sha256"])
        with self.assertRaises(inventory.Stop):
            guard.project_snapshot(self.mac, self.home)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "PrivateUser 工作"
        self.home.mkdir()
        self.mac = inventory.Layout(self.home, "macos", {})
        self.cli = self.mac.cli
        self.desktop = self.mac.roots["mac-desktop"][1]
        self.gateway = self.mac.roots["mac-gateway"][1]

    def test_empty_and_stable(self):
        before = guard.snapshot(self.mac)
        self.assertEqual(before["files"], 0)
        self.assertFalse(self.cli.exists())
        self.assertFalse(self.mac.vault.exists())
        folder = self.cli / "projects/private-folder"
        folder.mkdir(parents=True)
        self.assertNotEqual(before["sha256"], guard.snapshot(self.mac)["sha256"])
        keep = _put(folder / "private-turn.jsonl", b"private-body")
        second = _put(folder / "a.jsonl", b"second")
        summary = guard.snapshot(self.mac)
        self.assertRegex(summary["sha256"], "^[a-f0-9]{64}$")
        self.assertEqual(summary["files"], 2)
        self.assertEqual(summary["bytes"], 18)
        report = json.dumps(summary)
        self.assertNotIn("private", report.lower())
        self.assertNotIn("jsonl", report)
        second.unlink()
        _put(second, b"second")
        self.assertEqual(summary, guard.snapshot(self.mac))
        keep.rename(folder / "renamed.jsonl")
        self.assertNotEqual(summary["sha256"], guard.snapshot(self.mac)["sha256"])

    def test_same_length_content_and_custom_cli(self):
        custom = self.home / "another-cli"
        layout = inventory.Layout(self.home, "macos", {"CLAUDE_CONFIG_DIR": str(custom)})
        leaves = ("history.jsonl", "file-history/test/file", "paste-cache/note", "image-cache/image",
                  "projects/project/session.jsonl", "projects/project/memory/MEMORY.md",
                  "memory/note", "CLAUDE.md", "plans/p.md", "tasks/1.json")
        for leaf in leaves:
            _put(self.cli / leaf)
        path = _put(custom / "projects/test/transcript.jsonl")
        previous = guard.snapshot(layout)
        self.assertEqual(previous["groups"]["cli"]["files"], len(leaves) + 1)
        info = path.stat()
        path.write_bytes(b"edit")
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        current = guard.snapshot(layout)
        self.assertNotEqual(previous["sha256"], current["sha256"])
        self.assertEqual(previous["bytes"], current["bytes"])
        self.assertEqual(previous["groups"]["desktop"], current["groups"]["desktop"])

    def test_desktop_profiles_and_windows_layout(self):
        env = {"APPDATA": str(self.home / "AppData/Roaming"),
               "LOCALAPPDATA": str(self.home / "AppData/Local")}
        win = inventory.Layout(self.home, "windows", env)
        for layout in (self.mac, win):
            with self.subTest(platform=layout.platform):
                standard = sum(kind == "desktop" for kind, _ in layout.roots.values())
                gateway = sum(kind == "gateway" for kind, _ in layout.roots.values())
                for kind, root in layout.roots.values():
                    if kind != "cli":
                        for leaf in ("claude-code-sessions/user/org/local_id.json", "typed-artifacts/deck",
                                     "scratch-workspaces/notes", "local-agent-mode-sessions/demo/audit.jsonl"):
                            _put(root / leaf)
                summary = guard.snapshot(layout)
                self.assertEqual(summary["groups"]["desktop"]["files"], standard * 4)
                self.assertEqual(summary["groups"]["gateway"]["files"], gateway * 4)
                self.assertEqual(summary["bytes"], (standard + gateway) * 16)

    def test_maintenance_and_external_paths_are_ignored(self):
        _put(self.cli / "projects/private/session.jsonl", b'{"cwd":"../unrelated-project"}')
        previous = guard.snapshot(self.mac)
        for root in (self.desktop, self.gateway):
            for leaf in ("Cache/a", "Code Cache/js", "Cookies", "configLibrary/credentials",
                         "vm_bundles/huge", "config.json", "plugin-mcp-auth/entry"):
                _put(root / leaf)
        for leaf in ("cache/model-catalog/model", "cache/changelog.md", "settings.json",
                     ".credentials.json", ".mcp.json"):
            _put(self.cli / leaf)
        _put(self.home / "unrelated-project/data")
        _put(self.mac.vault / "demo/manifest.json")
        self.assertEqual(previous, guard.snapshot(self.mac))

    def test_nested_vm_and_credentials_are_never_opened(self):
        base = self.gateway / "local-agent-mode-sessions/example"
        for leaf in ("vm_bundles/vm/disk", "configLibrary/key", ".credentials.json",
                     ".env.local", "vm.vhdx", "saved/.ssh/id_rsa"):
            _put(base / leaf)
        with patch.object(os, "open", side_effect=AssertionError("unexpected file read")):
            summary = guard.snapshot(self.mac)
        self.assertEqual(summary["excluded"], 6)
        self.assertEqual(summary["files"], 0)

    def test_access_errors_stop_without_disclosure(self):
        _put(self.cli / "projects/private/secret.jsonl")
        for method in ("open", "scandir"):
            with self.subTest(method=method):
                with patch.object(os, method, side_effect=PermissionError("private/secret.jsonl")):
                    with self.assertRaises(inventory.Stop) as caught:
                        guard.snapshot(self.mac)
                self.assertNotIn("secret", str(caught.exception))

    def test_symlinks_and_hardlinks(self):
        target = _put(self.home / "outside/data")
        folder = self.cli / "projects/one"
        folder.mkdir(parents=True)
        os.link(target, folder / "hardlink")
        self.assertEqual(guard.snapshot(self.mac)["skipped_links"], 1)
        try:
            (folder / "file-link").symlink_to(target)
            (self.cli / "tasks").symlink_to(target.parent, target_is_directory=True)
            self.desktop.parent.mkdir(parents=True)
            self.desktop.symlink_to(target.parent, target_is_directory=True)
        except OSError:
            self.skipTest("symlink privilege unavailable")
        with patch.object(os, "open", side_effect=AssertionError("link followed")):
            summary = guard.snapshot(self.mac)
        self.assertEqual(summary["skipped_links"], 4)
        self.assertEqual(summary["files"], 0)

    def test_windows_reparse_point(self):
        env = {"APPDATA": str(self.home / "AppData/Roaming")}
        win = inventory.Layout(self.home, "windows", env)
        junction = win.roots["roaming-gateway"][1] / "scratch-workspaces"
        _put(junction / "outside")
        original = Path.lstat

        def lstat(path):
            if path == junction:
                return SimpleNamespace(st_mode=0o040755, st_file_attributes=0x400)
            return original(path)

        with patch.object(Path, "lstat", lstat):
            report = guard.snapshot(win)
        self.assertEqual(report["skipped_links"], 1)
        self.assertEqual(report["files"], 0)

    def test_streaming_and_timeout(self):
        path = _put(self.cli / "history.jsonl", b"01234567X")
        with patch.object(guard, "_BLOCK", 4):
            old = guard.snapshot(self.mac)
            path.write_bytes(b"01234567Y")
            self.assertNotEqual(old["sha256"], guard.snapshot(self.mac)["sha256"])
        with patch.object(guard, "_TIMEOUT", 0):
            with self.assertRaisesRegex(inventory.Stop, "超时"):
                guard.snapshot(self.mac)

    def test_changed_while_opening(self):
        path = _put(self.cli / "history.jsonl")
        original = os.open

        def changed(target, flags):
            path.write_bytes(b"changed")
            return original(target, flags)

        with patch.object(os, "open", changed):
            with self.assertRaisesRegex(inventory.Stop, "变化"):
                guard.snapshot(self.mac)


if __name__ == "__main__":
    unittest.main(verbosity=2)
