"""Isolated acceptance runs. Never write to a live Claude installation."""
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import care
import checklist as c
import inventory
import maintenance as ops


def put(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


class ChecklistTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "Private User"
        self.home.mkdir()
        self.layout = inventory.Layout(self.home,"macos",{})
        self.root = self.layout.roots["mac-gateway"][1]
        put(self.root/"config.json",b'{"lastKnownAccountUuid":"private-account"}')
        self.cache = put(self.root/"GPUCache/index", b"unique-cache")
        self.other = put(self.root/"Code Cache/index", b"keep")
        self.paper = put(self.home/"project/secret-title.pdf", b"paper")
        self.transcript = put(self.layout.cli/"projects/demo/conversation.jsonl",b"private-data")
        self.settings = put(self.layout.cli/"settings.json",
                            b'{"env":{"ANTHROPIC_API_KEY":"secret-key","DISABLE_COMPACT":"1"}}')
        self.args = dict(action="clean", scope=["gateway"], profile="mac-gateway", only=["GPUCache"],
                         approve=None, project=self.paper.parent, batch=None)
        for obj, attr, value in [(care, "process_state","idle"), (ops,"process_state","idle"),
                (care,"legacy_network",{}),(c,"self_check",c.row("S01","PASS","测试样本","继续"))]:
            mock = patch.object(obj,attr,return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def run_step(self, **kw):
        return c.execute(self.layout,SimpleNamespace(**{**self.args,**kw}), care.audit,care.handover)

    def apply_step(self, **kw):
        preview = self.run_step(**kw)
        self.assertEqual(preview["blocked"],[])
        return self.run_step(approve=preview["approval"],**kw)

    def test_order_and_missing_evidence(self):
        rows = self.run_step(action="checklist")["checks"]
        self.assertEqual(len(rows), 34)
        self.assertEqual(tuple(r["id"] for r in rows), c.ORDER)
        for invalid in (rows[:-1], rows[1:]+rows[:1], rows[1:]+[rows[-1]],
                        [dict(rows[0],evidence=" ")] + rows[1:],
                        [dict(rows[0],status="maybe")] + rows[1:]):
            with self.assertRaises(inventory.Stop):
                c.validate(invalid)
        self.assertFalse(self.layout.vault.exists())

    def test_cannot_skip_inspection(self):
        real = c.inspections.evaluate
        with patch.object(c.inspections,"evaluate",side_effect=lambda a,h:real(a,h)[1:]):
            with self.assertRaises(inventory.Stop):
                self.run_step(approve="0"*16)
        self.assertTrue(self.cache.exists())

    def test_dry_run_and_privacy(self):
        r = self.run_step()
        self.assertEqual(r["phase"],"preview")
        self.assertTrue(self.cache.exists())
        self.assertFalse(self.layout.vault.exists())
        self.assertEqual(len(r["approval"]),16)
        self.assertIn("M02", r["not_checked"])
        self.assertIn("P05", r["not_checked"])
        self.assertEqual(sum(r["counts"].values()),34)
        self.assertIn("P04",c.render(r))
        self.check_private(json.dumps(r)+c.render(r))

    def check_private(self, text):
        for word in ("private-account","secret-title","private-data","secret-key","Private User","unique-cache"):
            self.assertNotIn(word,text)

    def test_process_and_selftest_block(self):
        for state in ("running","unknown"):
            with patch.object(care,"process_state",return_value=state):
                r = self.run_step()
                self.assertIn("S02",r["blocked"])
                self.assertNotIn("approval",r)
        with patch.object(c,"self_check",return_value=c.row("S01","BLOCK","测试失败","停止")):
            self.assertIn("S01",self.run_step(approve="0"*16)["blocked"])
        self.assertFalse(self.layout.vault.exists())

    def test_scope_mismatch_and_old_token(self):
        old = ops.clean(self.layout,["gateway"],None,"mac-gateway",["GPUCache"])["approval"]
        self.assertIn("P05",self.run_step(approve=old)["blocked"])
        code = self.run_step()["approval"]
        self.assertIn("P05",self.run_step(approve=code,only=None)["blocked"])
        self.assertIn("P05",self.run_step(approve=code,project=None)["blocked"])
        self.assertIn("P04",self.run_step(only=["GPUCache","ShaderCache"])["blocked"])
        self.assertTrue(self.cache.exists())

    def test_changed_between_steps(self):
        code = self.run_step()["approval"]
        self.paper.write_bytes(b"edits")
        self.assertIn("P05",self.run_step(approve=code)["blocked"])
        code = self.run_step()["approval"]
        self.transcript.write_bytes(b"private-edit")
        self.assertIn("P05",self.run_step(approve=code)["blocked"])
        self.assertTrue(self.cache.exists())

    def test_windows_cache_preview_and_receipts(self):
        from test_windows_paths import suffix
        self.layout = inventory.Layout(self.home, "windows", {
            "APPDATA": str(self.home / "AppData/Roaming"), "LOCALAPPDATA": str(self.home / "AppData/Local")})
        profile = "roaming-gateway"
        root = self.layout.roots[profile][1]
        put(root / "config.json", b"{}")
        slot = self.layout.vault / "20000101T000000Z-0123456789" / "c000"
        key = profile + "/Code Cache"
        item = put(root / "Code Cache" / suffix(slot, 223), b"cache")
        other = put(root / "GPUCache" / suffix(slot, 248), b"preserve")
        self.args.update(profile=profile, only=["Code Cache"])
        blocked = self.run_step(only=["Code Cache", "GPUCache"])
        self.assertIn("P04", blocked["blocked"])
        self.assertNotIn("approval", blocked)
        self.assertIn("248", blocked["scope"]["skipped_reasons"][profile + "/GPUCache"])
        self.assertFalse(self.layout.vault.exists())
        preview = self.run_step()
        self.assertEqual(preview["blocked"], [])
        self.assertEqual(preview["scope"]["windows_paths"][key]["target_units"], 223)
        self.assertIn("223", c.render(preview))
        self.check_private(c.render(preview))
        done = self.run_step(approve=preview["approval"])
        self.assertEqual(done["blocked"], [])
        self.assertEqual(done["scope"]["items"], {key: "quarantined"})
        self.assertFalse(item.exists())
        batch = done["batch"]
        self.assertEqual(self.run_step(action="checklist", batch=batch)["blocked"], [])
        self.assertEqual(self.apply_step(action="restore", batch=batch)["blocked"], [])
        self.assertEqual(item.read_bytes(), b"cache")
        self.assertEqual(other.read_bytes(), b"preserve")
        self.assertEqual(self.transcript.read_bytes(), b"private-data")

    def test_batch_recheck_and_restore(self):
        r = self.apply_step()
        self.assertEqual(r["blocked"],[])
        batch = r["batch"]
        self.assertFalse(self.cache.exists())
        self.assertTrue(self.other.exists())
        receipt = self.layout.vault/batch/"checklist-quarantined.json"
        self.check_private(receipt.read_text(encoding="utf8"))
        self.assertEqual(self.run_step(action="checklist",batch=batch)["blocked"],[])
        self.assertIn("V03",self.run_step(action="checklist",batch=batch,project=None)["blocked"])
        self.paper.write_bytes(b"edit")
        self.assertIn("V03",self.run_step(action="checklist",batch=batch)["review"])
        self.transcript.write_bytes(b"new")
        r = self.apply_step(action="restore",batch=batch)
        self.assertEqual(r["blocked"],[])
        self.assertEqual(self.transcript.read_bytes(),b"new")
        self.assertEqual(self.paper.read_bytes(),b"edit")
        self.assertEqual(self.cache.read_bytes(),b"unique-cache")
        self.assertEqual(self.run_step(action="checklist",batch=batch)["blocked"],[])
        self.assertIn("P04",self.run_step(action="restore",batch=batch)["blocked"])

    def test_recreated_is_not_verified(self):
        batch = self.apply_step()["batch"]
        put(self.cache,b"new")
        self.assertIn("V01",self.run_step(action="checklist",batch=batch)["blocked"])
        self.assertNotIn("approval",self.run_step(action="restore",batch=batch))
        self.assertEqual(self.cache.read_bytes(),b"new")

    def test_settings_lifecycle(self):
        original = self.settings.read_bytes()
        for args in (dict(action="optimize",area=["compaction"],keep_provider=None),dict(action="retain",days=120)):
            result = self.apply_step(**args)
            batch = result["batch"]
            self.assertEqual(result["blocked"],[])
            self.assertEqual(result["scope"]["items"],{"settings":"configured"})
            self.assertNotEqual(original,self.settings.read_bytes())
            self.check_private((self.layout.vault/batch/"checklist-configured.json").read_text(encoding="utf8"))
            self.apply_step(action="restore",batch=batch)
            self.assertEqual(original,self.settings.read_bytes())

    def test_unmatched_transcript_stops(self):
        put(self.root/"claude-code-sessions/a/o/local_t.json",b'{"cliSessionId":"missing","isArchived":false}')
        r = self.run_step()
        self.assertIn("A08",r["blocked"])
        self.assertNotIn("approval",r)

    def test_damaged_receipt(self):
        batch = self.apply_step()["batch"]
        path = self.layout.vault/batch/"checklist-quarantined.json"
        record = json.loads(path.read_bytes())
        record["record"]["preflight"].pop()
        record["digest"] = ops.fingerprint(record["record"])
        path.write_text(json.dumps(record), encoding="utf8")
        self.assertIn("V05",self.run_step(action="checklist",batch=batch)["blocked"])

    def test_restore_must_keep_project(self):
        batch = self.apply_step()["batch"]
        alternate = put(self.home/"another/document.pdf", b"paper")
        for wrong in (None,alternate.parent):
            r = self.run_step(action="restore",batch=batch,project=wrong)
            self.assertIn("P04",r["blocked"])
            self.assertNotIn("approval",r)
            self.assertIn("V03",self.run_step(action="checklist",batch=batch,project=wrong)["blocked"])

    def test_nonexistent_project(self):
        r = self.run_step(project=self.home/"does-not-exist")
        self.assertIn("P03",r["blocked"])
        self.assertNotIn("approval",r)

    def test_unknown_batch(self):
        result = self.run_step(action="checklist",batch="../invalid")
        self.assertIn("V05",result["blocked"])
        self.assertEqual(result["decision"],"STOP")
        self.assertNotIn("invalid",c.render(result))

    def test_work_drift_after_write(self):
        original = ops.clean
        def simulate(*args):
            done = original(*args)
            if args[2]:
                self.transcript.write_bytes(b"newer")
            return done
        with patch.object(ops,"clean",side_effect=simulate):
            r = self.apply_step()
        self.assertIn("V02",r["blocked"])
        self.assertEqual(self.transcript.read_bytes(),b"newer")
        self.assertIn("V05",self.run_step(action="checklist",batch=r["batch"])["blocked"])
