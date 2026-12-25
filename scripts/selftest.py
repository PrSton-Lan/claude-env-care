"""Fixture-only regression tests. Run on the destination computer with -I -B."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import inventory
import maintenance as ops
from settings_audit import scan


def put(path, data=b"demo"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class CareTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.home = Path(holder.name).resolve() / "测试 User"
        self.home.mkdir()
        self.env = {"LOCALAPPDATA": str(self.home / "AppData/Local"),
                    "APPDATA": str(self.home / "AppData/Roaming")}
        self.mac = inventory.Layout(self.home, "macos", {})
        self.win = inventory.Layout(self.home, "windows", self.env)
        self.cli = self.home / ".claude"
        self.settings = put(self.cli / "settings.json", b'{"env":{"ANTHROPIC_AUTH_TOKEN":"private-test"}}')
        self.cache = put(self.cli / "cache/model-catalog/models.json")
        self.mock = patch.object(ops, "process_state", return_value="idle")
        self.mock.start()
        self.addCleanup(self.mock.stop)

    def execute(self, layout, scope):
        plan = ops.clean(layout, [scope], None)
        self.assertTrue(plan["items"])
        return ops.clean(layout, [scope], plan["approval"])

    def undo(self, layout, batch):
        plan = ops.restore(layout, batch, None)
        return ops.restore(layout, batch, plan["approval"])

    def check_desktops(self, layout):
        protected = []
        pending = []
        for name, (group, root) in layout.roots.items():
            if group == "cli":
                continue
            put(root / "config.json", b"{}")
            cache = put(root / "Code Cache/js/data", name.encode())
            (pending if group == "gateway" else protected).append((cache, name.encode()))
            for leaf in ("local-agent-mode-sessions/a/b/demo/audit.jsonl", "typed-artifacts/deck",
                         "configLibrary/secret", "Cookies", "Local Storage/db", "plugin-mcp-auth/entry",
                         "claude-code-sessions/a/b/local_demo.json", "scratch-workspaces/files/image"):
                protected.append((put(root / leaf), b"demo"))
        report = self.execute(layout, "gateway")
        self.assertTrue(all(not p.exists() for p, _ in pending))
        self.assertTrue(all(p.read_bytes() == data for p, data in protected))
        self.assertTrue(self.cache.is_file())
        self.undo(layout, report["batch"])
        self.assertTrue(all(p.read_bytes() == data for p, data in pending + protected))

    def test_mac_roundtrip(self):
        self.check_desktops(self.mac)

    def test_windows_msix_and_legacy_roundtrip(self):
        self.check_desktops(self.win)
        self.assertEqual(len(self.win.roots), 13)

    def test_protected_cli_trees(self):
        files = [put(self.cli / leaf) for leaf in ("history.jsonl", "file-history/demo/a", "image-cache/a",
                 "paste-cache/a", "skills/a", "hooks/a", "projects/project/demo.jsonl", "cache/other",
                 "plugins/a", "sessions/a", "backups/a", ".credentials.json")]
        self.execute(self.mac, "cli")
        self.assertTrue(all(p.read_bytes() == b"demo" for p in files))

    def test_no_write_for_preview(self):
        plan = ops.cache_plan(self.mac, ["cli"])
        self.assertTrue(plan["items"])
        self.assertFalse(self.mac.vault.exists())

    def test_protected_root_inside_cache(self):
        for platform, label in (("macos", "mac-gateway"), ("windows", "msix-local-gateway")):
            layout = inventory.Layout(self.home, platform, self.env)
            root = layout.roots[label][1]
            put(root / "config.json", b"{}")
            custom = root / "Cache/active"
            record = put(custom / "projects/demo/history.jsonl")
            for value in (str(custom), str(custom.parent), str(custom).upper(), "../bad"):
                cfg = inventory.Layout(self.home, platform, dict(self.env, CLAUDE_CONFIG_DIR=value))
                self.assertFalse(ops.cache_plan(cfg, ["gateway"])["items"])
            self.assertTrue(record.is_file())

    def test_alias_pair(self):
        root = self.mac.roots["mac-gateway"][1]
        put(root / "config.json", b"{}")
        put(root / "Cache.noindex/a")
        try:
            (root / "Cache").symlink_to("Cache.noindex", target_is_directory=True)
        except OSError:
            self.skipTest("symlink privilege unavailable")
        plan = ops.cache_plan(self.mac, ["gateway"])
        self.assertFalse(plan["items"])
        self.assertEqual(len(plan["skipped"]), 2)

    def test_redirected_windows(self):
        layout = inventory.Layout(self.home, "windows", {"APPDATA": str(self.home / "AppData/fake")})
        root = layout.roots["roaming-gateway"][1]
        put(root / "config.json", b"{}")
        put(root / "Code Cache/data")
        self.assertFalse(ops.cache_plan(layout, ["gateway"])["items"])

    def test_misplaced_history(self):
        record = put(self.cache.parent / "sessions/notes.jsonl")
        plan = ops.cache_plan(self.mac, ["cli"])
        self.assertFalse(plan["items"])
        self.assertTrue(record.is_file())

    def test_reparse_point(self):
        from types import SimpleNamespace
        original = Path.lstat
        def probe(p):
            if p == self.cache:
                return SimpleNamespace(st_mode=0o100600, st_file_attributes=0x400)
            return original(p)
        with patch.object(Path, "lstat", probe):
            with self.assertRaises(inventory.Stop):
                inventory.safe(self.cache)
            self.assertFalse(ops.cache_plan(self.win, ["cli"])["items"])

    def test_distinct_retention(self):
        self.settings.write_bytes(b'{"cleanupPeriodDays":45,"desktopSessionCleanupPeriodDays":60}')
        report = scan(self.home, self.cli, None, "macos")
        self.assertEqual(report["sources"]["用户"]["retention_days"]["desktopSessionCleanupPeriodDays"], 60)
        preview = ops.retain(self.mac, 90, None)
        r = ops.retain(self.mac, 90, preview["approval"])
        self.assertEqual(json.loads(self.settings.read_bytes())["desktopSessionCleanupPeriodDays"], 60)
        self.undo(self.mac, r["batch"])

    def test_windows_processes(self):
        with patch.dict(os.environ, {"SystemRoot": str(self.home)}):
            for record, status in ((b'"Claude.exe","100"', "running"),
                                   (b'"Explorer.exe","101"', "idle"), (b"ERROR", "unknown")):
                with patch.object(inventory.subprocess, "check_output", return_value=record):
                    self.assertEqual(inventory.process_state("windows"), status)
            with patch.object(inventory.subprocess, "check_output", return_value=b'"node.exe","101"'):
                with patch.object(inventory.subprocess, "run") as run:
                    for rc, status in ((21, "running"), (22, "unknown"), (0, "idle")):
                        run.return_value.returncode = rc
                        self.assertEqual(inventory.process_state("windows"), status)

    def test_batches_and_receipt_interruption(self):
        self.assertEqual(ops.batches(self.mac)["batches"], [])
        self.assertFalse(self.mac.vault.exists())
        write = ops.write_manifest
        def fail(batch, state):
            if state["status"] != "pending":
                raise OSError()
            write(batch, state)
        with patch.object(ops, "write_manifest", side_effect=fail):
            with self.assertRaisesRegex(inventory.Stop, "verify --batch"):
                self.execute(self.mac, "cli")
        item = ops.batches(self.mac)["batches"][0]
        self.assertEqual(item["status"], "pending")
        self.undo(self.mac, item["batch"])
        self.assertTrue(self.cache.exists())

    def test_settings_limit(self):
        raw = b'{}' + b' ' * (ops.MAX_BYTES - 2)
        self.settings.write_bytes(raw)
        with self.assertRaises(inventory.Stop):
            ops.retain(self.mac, 90, None)
        self.assertEqual(self.settings.read_bytes(), raw)

    def test_running_and_unknown(self):
        for state in ("running", "unknown"):
            with patch.object(ops, "process_state", return_value=state):
                with self.assertRaises(inventory.Stop):
                    self.execute(self.mac, "cli")
        self.assertTrue(self.cache.exists())

    def test_stale_preview(self):
        p = ops.cache_plan(self.mac, ["cli"])
        self.cache.write_bytes(b"new")
        with self.assertRaises(inventory.Stop):
            ops.clean(self.mac, ["cli"], p["approval"])
        self.assertEqual(self.cache.read_bytes(), b"new")

    def test_restore_recreated(self):
        r = self.execute(self.mac, "cli")
        put(self.cache, b"new")
        with self.assertRaises(inventory.Stop):
            self.undo(self.mac, r["batch"])
        self.assertEqual(self.cache.read_bytes(), b"new")
        self.assertIn("recreated", ops.verify(self.mac, r["batch"])["items"].values())

    def test_tampered_quarantine(self):
        r = self.execute(self.mac, "cli")
        stored = next((self.mac.vault / r["batch"]).glob("*/models.json"))
        stored.write_bytes(b"changed")
        with self.assertRaises(inventory.Stop):
            self.undo(self.mac, r["batch"])
        self.assertFalse(self.cache.exists())

    def test_failed_second_move(self):
        changelog = put(self.cli / "cache/changelog.md")
        original = ops.move_new
        def fail(src, dst):
            if src == self.cache.parent:
                raise PermissionError("blocked")
            original(src, dst)
        with patch.object(ops, "move_new", side_effect=fail):
            with self.assertRaises(inventory.Stop):
                self.execute(self.mac, "cli")
        self.assertEqual(changelog.read_bytes(), b"demo")
        self.assertTrue(self.cache.is_file())

    def test_settings_exact_rollback(self):
        for raw in (b'{}', self.settings.read_bytes(), b'\xef\xbb\xbf{ "cleanupPeriodDays": 45, "hooks":{} }\n'):
            self.settings.write_bytes(raw)
            preview = ops.retain(self.mac, 90, None)
            r = ops.retain(self.mac, 90, preview["approval"])
            self.assertEqual(json.loads(self.settings.read_bytes())["cleanupPeriodDays"], 90)
            self.assertNotIn("private-test", (self.mac.vault / r["batch"] / "manifest.json").read_text())
            self.undo(self.mac, r["batch"])
            self.assertEqual(self.settings.read_bytes(), raw)

    def test_settings_changed(self):
        r = ops.retain(self.mac, 120, ops.retain(self.mac, 120, None)["approval"])
        self.settings.write_bytes(b'{"cleanupPeriodDays":120,"new":true}')
        with self.assertRaises(inventory.Stop):
            self.undo(self.mac, r["batch"])

    def test_settings_validation(self):
        with self.assertRaises(inventory.Stop):
            ops.retain(self.mac, 15, None)
        self.settings.write_bytes(b'{"env":{},"env":{}}')
        with self.assertRaises(ValueError):
            ops.retain(self.mac, 120, None)
        with self.assertRaises(inventory.Stop):
            ops.verify(self.mac, "../anything")

    def test_unsafe_paths(self):
        custom = inventory.Layout(self.home, "macos", {"CLAUDE_CONFIG_DIR": str(self.home / "other")})
        self.assertFalse(ops.cache_plan(custom, ["cli"])["items"])
        invalid = inventory.Layout(self.home, "windows", {"APPDATA": "../outside"})
        self.assertEqual(set(invalid.roots), {"cli"})
        os.link(self.settings, self.cache.parent / "linked")
        self.assertFalse(ops.cache_plan(self.mac, ["cli"])["items"])

    def test_links(self):
        link = self.cache.parent / "external"
        try:
            link.symlink_to(self.settings)
        except OSError:
            self.skipTest("symlink privilege unavailable")
        self.assertFalse(ops.cache_plan(self.mac, ["cli"])["items"])

    def test_redaction(self):
        put(self.home / "proj/.claude/settings.json",
            b'{"env":{"ANTHROPIC_API_KEY":"private-test","ANTHROPIC_BASE_URL":"https://user:pw@secret-domain/path"}}')
        report = scan(self.home, self.cli, self.home / "proj", "macos")
        self.assertTrue(report["findings"])
        self.assertNotIn("private-test", json.dumps(report))
        self.assertNotIn("secret-domain", json.dumps(report))

    def test_session_match(self):
        root = self.mac.roots["mac-gateway"][1]
        put(root / "claude-code-sessions/user/org/local_1.json", b'{"cliSessionId":"abc"}')
        put(root / "claude-code-sessions/user/org/local_2.json", b'{"cliSessionId":"unavailable"}')
        put(self.cli / "projects/folder/abc.jsonl", b"not parsed")
        counts = inventory.protected_summary(self.mac)["profiles"]["mac-gateway"]
        self.assertEqual((counts["matched"], counts["unmatched"]), (1, 1))


def load_tests(loader, tests, pattern):
    import test_maintenance, test_gateway_audit, test_handover, test_work_guard
    import test_checklist, test_inspections, test_windows_paths
    for module in (test_maintenance, test_gateway_audit, test_handover, test_work_guard,
                   test_inspections, test_checklist, test_windows_paths):
        tests.addTests(loader.loadTestsFromModule(module))
    return tests


if __name__ == "__main__":
    if sys.argv[1:] == ["--json"]:
        suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
        result = unittest.TestResult()
        suite.run(result)
        bad = [t.id() for t, _ in result.errors + result.failures + result.expectedFailures]
        bad.extend(t.id() for t in result.unexpectedSuccesses)
        print(json.dumps({"total": result.testsRun, "failed": bad,
                          "skipped": [t.id() for t, _ in result.skipped]}))
        sys.exit(int(bool(bad)))
    unittest.main(verbosity=2)
