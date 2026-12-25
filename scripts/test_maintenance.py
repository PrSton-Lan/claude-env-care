"""Integration checks for guarded changes and byte-perfect recovery."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory
import maintenance as ops
import optimize
import privacy
import settings_audit
from work_guard import snapshot


def put(path, raw=b"sample"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / "测试"
        self.home.mkdir()
        self.layout = inventory.Layout(self.home, "macos", {})
        self.cli = self.layout.cli
        self.settings = put(self.cli / "settings.json")
        self.record = put(self.cli / "projects/project/cli.jsonl", b"before")
        mock = patch.object(ops, "process_state", return_value="idle")
        mock.start()
        self.addCleanup(mock.stop)

    def apply(self, raw, areas, keep=None):
        self.settings.write_bytes(raw)
        plan = ops.optimize(self.layout, areas, keep, None)
        self.assertEqual(self.settings.read_bytes(), raw)
        self.assertNotIn("undo", plan)
        report = ops.optimize(self.layout, areas, keep, plan["approval"])
        self.assertEqual(report["work_check"]["result"], "unchanged")
        receipt = (self.layout.vault / report["batch"] / "manifest.json").read_bytes()
        for word in ("demo-secret", "never-print", "private-host", "private-setup"):
            self.assertNotIn(word.encode(), receipt + json.dumps(plan).encode())
        return report["batch"]

    def undo(self, batch):
        token = ops.restore(self.layout, batch, None)["approval"]
        return ops.restore(self.layout, batch, token)

    def test_json_ranges(self):
        parts = ['"DISABLE_COMPACT":"1"', '"CLAUDE_CODE_MAX_CONTEXT_TOKENS" : "512000"',
                 '"API_TIMEOUT_MS": 5', '"ANTHROPIC_AUTH_TOKEN":"demo-secret"',
                 '"ANTHROPIC_BASE_URL":"https://private-host"', '"OTHER":"中文, } \\""']
        for i in range(len(parts)):
            raw = ('\ufeff {\r\n  "env":{ ' + ',\n '.join(parts[i:]+parts[:i]) +
                   ' },"hooks":{"env":{"API_TIMEOUT_MS":"private-setup"}}}\r\n').encode()
            batch = self.apply(raw, ["compaction","timeout","window"])
            keep = {k:v for k,v in json.loads(raw)["env"].items() if k in ("OTHER","ANTHROPIC_AUTH_TOKEN","ANTHROPIC_BASE_URL")}
            updated = json.loads(self.settings.read_bytes())
            self.assertEqual(updated["env"], keep)
            self.assertEqual(updated["hooks"], json.loads(raw)["hooks"])
            self.undo(batch)
            self.assertEqual(raw, self.settings.read_bytes())

    def test_all_fields(self):
        raw = b'{"env":{"DISABLE_COMPACT":true,"DISABLE_AUTO_COMPACT":"on"}}'
        self.undo(self.apply(raw, ["compaction"]))
        self.assertEqual(self.settings.read_bytes(), raw)

    def test_output_only(self):
        raw = b'{"env":{"CLAUDE_CODE_MAX_OUTPUT_TOKENS":"16000","MAX_THINKING_TOKENS":0,"DISABLE_COMPACT":"1"}}'
        batch = self.apply(raw, ["output"])
        self.assertEqual(json.loads(self.settings.read_bytes())["env"], {"DISABLE_COMPACT":"1"})
        self.undo(batch)
        self.assertEqual(self.settings.read_bytes(), raw)

    def test_provider_conflict(self):
        raw = b'{"env":{"CLAUDE_CODE_USE_BEDROCK":"1","CLAUDE_CODE_USE_VERTEX":"true","ANTHROPIC_API_KEY":"demo-secret"}}'
        batch = self.apply(raw, [], "vertex")
        self.assertEqual(json.loads(self.settings.read_bytes())["env"], {"CLAUDE_CODE_USE_VERTEX":"true","ANTHROPIC_API_KEY":"demo-secret"})
        self.undo(batch)
        with self.assertRaises(inventory.Stop):
            ops.optimize(self.layout, [], "foundry", None)
        self.settings.write_bytes(raw.replace(b"ANTHROPIC_API_KEY", b"ANTHROPIC_BASE_URL"))
        with self.assertRaises(inventory.Stop):
            ops.optimize(self.layout, [], "vertex", None)

    def test_sensitive_or_unsupported(self):
        for raw in (b'{"env":{"API_TIMEOUT_MS":"never-print"}}', b'{"env":{"API_TIMEOUT_MS":[]}}',
                    b'{"env":{"ANTHROPIC_API_KEY":"private-setup"}}'):
            self.settings.write_bytes(raw)
            with self.assertRaises(inventory.Stop):
                ops.optimize(self.layout, ["timeout"], None, None)
            self.assertEqual(raw, self.settings.read_bytes())
        self.assertFalse(self.layout.vault.exists())

    def test_newer_settings(self):
        batch = self.apply(b'{"env":{"API_TIMEOUT_MS":"50"}}', ["timeout"])
        self.settings.write_bytes(b'{"env":{"API_TIMEOUT_MS":"30"}}')
        with self.assertRaises(inventory.Stop):
            self.undo(batch)
        self.assertEqual(self.settings.read_bytes(), b'{"env":{"API_TIMEOUT_MS":"30"}}')

    def test_protected_change_during_write(self):
        put(self.cli / "cache/model-catalog/file")
        token = ops.clean(self.layout, ["cli"], None)["approval"]
        move = ops.move_new
        def changed(src,dst):
            move(src,dst)
            self.record.write_bytes(b"edited")
        with patch.object(ops, "move_new", side_effect=changed):
            with self.assertRaisesRegex(inventory.Stop, "verify --batch"):
                ops.clean(self.layout, ["cli"], token)
        batch = ops.batches(self.layout)["batches"][0]["batch"]
        self.assertEqual(ops.verify(self.layout,batch,True)["work_check"]["result"], "changed-since-batch")
        self.undo(batch)
        self.assertEqual(self.record.read_bytes(), b"edited")

    def test_unreadable_work(self):
        f = put(self.cli / "cache/model-catalog/db")
        token = ops.clean(self.layout, ["cli"], None)["approval"]
        with patch.object(ops, "snapshot", side_effect=inventory.Stop("blocked")):
            with self.assertRaises(inventory.Stop):
                ops.clean(self.layout, ["cli"], token)
        self.assertTrue(f.exists())

    def test_scope_and_user_file(self):
        win = inventory.Layout(self.home, "windows", {"LOCALAPPDATA": str(self.home/"AppData/Local")})
        a = win.roots["windows-data-flat"][1]
        b = win.roots["windows-data"][1]
        for root in (a,b):
            put(root/"config.json", b'{}')
            put(root/"GPUCache/c")
        paper = put(a/"Code Cache/work.pdf")
        p = ops.clean(win,["desktop"],None,"windows-data-flat")
        self.assertEqual(set(p["items"]), {"windows-data-flat/GPUCache"})
        self.assertIn("windows-data-flat/Code Cache",p["skipped"])
        with self.assertRaises(inventory.Stop):
            ops.clean(win,["desktop"],p["approval"])
        r = ops.clean(win,["desktop"],p["approval"],"windows-data-flat")
        self.assertTrue(paper.exists() and (b/"GPUCache/c").exists())
        self.assertEqual(ops.verify(win,r["batch"],True)["work_check"]["result"], "unchanged")
        self.assertFalse((a/"GPUCache").exists())
        with self.assertRaises(inventory.Stop):
            ops.clean(win, ["gateway"], None, "windows-data")

    def test_one_folder_only(self):
        key = "mac-gateway"
        root = self.layout.roots[key][1]
        put(root / "config.json", b"{}")
        other = put(root / "Cache/keep")
        one = put(root / "GPUCache/index")
        plan = ops.clean(self.layout, ["gateway"], None, key, ["GPUCache"])
        self.assertEqual(list(plan["items"]), ["mac-gateway/GPUCache"])
        with self.assertRaises(inventory.Stop):
            ops.clean(self.layout, ["gateway"], plan["approval"], key, ["Cache"])
        with self.assertRaises(inventory.Stop):
            ops.clean(self.layout, ["gateway"], None, key, ["../Cache"])
        done = ops.clean(self.layout, ["gateway"], plan["approval"], key, ["GPUCache"])
        self.assertTrue(other.exists() and not one.exists())
        self.undo(done["batch"])
        self.assertTrue(other.exists() and one.exists())

    def test_legacy_receipt(self):
        win = inventory.Layout(self.home, "windows", {"LOCALAPPDATA":str(self.home/"AppData/Local")})
        old = inventory.Layout(self.home, "windows", {"LOCALAPPDATA":str(self.home/"AppData/Local")})
        for key in inventory.EXTRA_ROOTS:
            del old.roots[key]
        self.assertEqual(ops.binding(old), ops.binding(win))
        receipt = ops.preview(old, "clean", {"scope":["cli"], "items":{}, "skipped":{}, "bytes":0})
        with ops.locked(old):
            batch,state = ops.begin(old,receipt)
            state.pop("protected_before")
            ops.write_manifest(batch,state)
        result = ops.verify(win,batch.name,True)
        self.assertEqual(result["work_check"]["result"], "no-baseline")

    def test_privacy(self):
        put(self.home/".claude.json",b'{"oauthAccount":{"emailAddress":"private-setup"},"primaryApiKey":"never-print"}')
        put(self.cli/".credentials.json", b"never-read")
        root = self.layout.roots["mac-gateway"][1]
        put(root/"config.json",b'{"lastKnownAccountUuid":"never-print"}')
        put(root/"Network/Cookies",b"never-read")
        report = privacy.review(self.layout)
        self.assertEqual(report["cli_credential_file"],"present")
        self.assertEqual(report["desktop"]["mac-gateway"]["cookie_store"],["absent","present"])
        self.assertIn("oauthAccount", report["cli_state"]["present"])
        self.assertNotIn("never",json.dumps(report))
        self.assertNotIn("private-setup",json.dumps(report))

    def test_security_warnings(self):
        raw = b'{"permissions":{"defaultMode":"bypassPermissions"},"env":{"NODE_TLS_REJECT_UNAUTHORIZED":"0","API_TIMEOUT_MS":"","ANTHROPIC_BASE_URL":"http://private-host/test"}}'
        self.settings.write_bytes(raw)
        with patch.dict(os.environ, {}, clear=True):
            results = settings_audit.scan(self.home,self.cli,None,"macos")
        self.assertEqual(len(results["findings"]),3)
        self.assertNotIn("private-host", json.dumps(results))
        self.assertEqual(raw,self.settings.read_bytes())


if __name__ == "__main__":
    unittest.main()
