"""Windows cache path regression tests using temporary, on-disk profiles."""
from pathlib import Path, PureWindowsPath
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory
import maintenance as ops


def units(path):
    return len(str(path).encode("utf-16-le")) // 2


def suffix(base, length, folder="js"):
    # A non-BMP character makes a code-point count fail at the 248-unit boundary.
    prefix = folder + "/🧪"
    if units(base / prefix) > length:
        raise unittest.SkipTest("temporary directory too long for fixed-length fixture")
    return Path(prefix + "x" * (length - units(base / prefix)))


def put(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


class WindowsPathTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        self.win = inventory.Layout(home, "windows", {"LOCALAPPDATA": str(home / "AppData/Local")})
        self.slot = self.win.vault / "20000101T000000Z-0123456789" / "c000"
        idle = patch.object(ops, "process_state", return_value="idle")
        idle.start()
        self.addCleanup(idle.stop)

    def profile(self, label):
        self.label = label
        self.root = self.win.roots[label][1]
        put(self.root / "config.json", b"{}")

    def clean(self, approval=None):
        return ops.clean(self.win, ["desktop"], approval, self.label)

    def quarantine(self):
        plan = self.clean()
        return self.win.vault / self.clean(plan["approval"])["batch"]

    def restore(self, batch):
        token = ops.restore(self.win, batch.name, None)["approval"]
        return ops.restore(self.win, batch.name, token)

    def test_283_units_shorten_to_223_and_round_trip(self):
        self.profile("local-desktop")
        name = self.label + "/Code Cache"
        relative = suffix(self.slot, 223, "electron-preload")
        source = put(self.root / "Code Cache" / relative, b"cache")
        plan = self.clean()
        self.assertEqual(plan["storage"], "short-v1")
        self.assertEqual(set(plan["items"]), {name})
        self.assertFalse(self.win.vault.exists())
        result = self.clean(plan["approval"])
        batch = self.win.vault / result["batch"]
        self.assertEqual(units(batch / ops.fingerprint(name) / relative), 283)
        saved = batch / "c000" / relative
        self.assertEqual(units(saved), 223)
        self.assertEqual(saved.read_bytes(), b"cache")
        self.assertFalse(source.exists())
        self.assertEqual(ops.verify(self.win, batch.name)["items"], {name: "quarantined"})
        self.assertEqual(self.restore(batch)["items"], {name: "original"})
        self.assertEqual(source.read_bytes(), b"cache")
        self.assertFalse(saved.exists())

    def check_limit(self, source_limit):
        self.profile("msix-local-desktop" if source_limit else "local-desktop")
        paths = {}
        for leaf, length in (("GPUCache", 247), ("Cache", 248), ("ShaderCache", 249)):
            root = self.root / leaf
            relative = suffix(root if source_limit else self.slot, length)
            paths[leaf] = put(root / relative, leaf.encode())
            src, dst = units(paths[leaf]), units(self.slot / relative)
            self.assertEqual(src if source_limit else dst, length)
            self.assertLess(dst if source_limit else src, 248)
        plan = self.clean()
        self.assertEqual(set(plan["items"]), {self.label + "/GPUCache"})
        self.assertEqual(set(plan["skipped"]), {self.label + "/Cache", self.label + "/ShaderCache"})
        self.assertEqual(plan["bytes"], len(b"GPUCache"))
        self.assertFalse(self.win.vault.exists())
        batch = self.win.vault / self.clean(plan["approval"])["batch"]
        self.assertFalse(paths["GPUCache"].exists())
        for leaf in ("Cache", "ShaderCache"):
            self.assertEqual(paths[leaf].read_bytes(), leaf.encode())
        self.restore(batch)
        self.assertEqual(paths["GPUCache"].read_bytes(), b"GPUCache")

    def test_source_limit_skips_only_long_entries(self):
        self.check_limit(source_limit=True)

    def test_destination_limit_skips_only_long_entries(self):
        self.check_limit(source_limit=False)

    def test_partial_restore_keeps_full_plan_slot_numbers(self):
        self.profile("local-desktop")
        # Discovery order differs from the sorted slot order.
        leaves = ("DawnCache", "GPUCache", "ShaderCache")
        for leaf in leaves:
            put(self.root / leaf / "index", leaf.encode())
        batch = self.quarantine()
        for index, leaf in enumerate(leaves):
            self.assertEqual((batch / f"c{index:03d}" / "index").read_bytes(), leaf.encode())
        (batch / "c000").rename(self.root / leaves[0])
        items = ops.verify(self.win, batch.name)["items"]
        self.assertEqual(items[self.label + "/DawnCache"], "original")
        self.assertEqual(list(items.values()).count("quarantined"), 2)
        self.assertEqual(set(self.restore(batch)["items"].values()), {"original"})
        for leaf in leaves:
            self.assertEqual((self.root / leaf / "index").read_bytes(), leaf.encode())

    def test_recreated_target_blocks_entire_restore(self):
        self.profile("local-desktop")
        for leaf in ("Cache", "GPUCache"):
            put(self.root / leaf / "index", leaf.encode())
        batch = self.quarantine()
        fresh = put(self.root / "GPUCache/index", b"new")
        self.assertEqual(ops.verify(self.win, batch.name)["items"],
                         {self.label + "/Cache": "quarantined", self.label + "/GPUCache": "recreated"})
        with self.assertRaises(inventory.Stop):
            self.restore(batch)
        self.assertEqual(fresh.read_bytes(), b"new")
        self.assertFalse((self.root / "Cache").exists())
        self.assertEqual((batch / "c000/index").read_bytes(), b"Cache")
        self.assertEqual((batch / "c001/index").read_bytes(), b"GPUCache")

    def test_legacy_hash_batch_verifies_and_restores(self):
        self.profile("local-desktop")
        name = self.label + "/GPUCache"
        root = self.root / "GPUCache"
        legacy = ops.fingerprint(name)
        relative = suffix(self.slot.parent / legacy, 248)
        original = put(root / relative, b"old")
        self.assertLess(units(original), 248)
        item = inventory.inventory(root)
        old = ops.preview(self.win, "clean", {
            "scope": ["desktop"], "profile": self.label, "only": [],
            "items": {name: item}, "skipped": {}, "bytes": item["bytes"],
        })
        with ops.locked(self.win):
            batch, state = ops.begin(self.win, old)
            root.rename(batch / legacy)
            state["status"] = "quarantined"
            ops.write_manifest(batch, state)
        self.assertEqual(units(batch / legacy / relative), 248)
        self.assertEqual(ops.verify(self.win, batch.name)["items"], {name: "quarantined"})
        self.assertEqual(self.restore(batch)["items"], {name: "original"})
        self.assertEqual(original.read_bytes(), b"old")

    def test_all_skipped_does_not_create_batch(self):
        self.profile("local-desktop")
        source = put(self.root / "Cache" / suffix(self.slot, 248), b"untouched")
        plan = self.clean()
        self.assertEqual(plan["items"], {})
        self.assertIn(self.label + "/Cache", plan["skipped"])
        with self.assertRaises(inventory.Stop):
            self.clean(plan["approval"])
        self.assertFalse(self.win.vault.exists())
        self.assertEqual(source.read_bytes(), b"untouched")

    def test_double_hash_preload_path(self):
        home = PureWindowsPath("C:/Users/testfixture")
        batch = home / "ClaudeBackups/env-care" / ops.BATCH_SAMPLE
        key = "roaming-desktop/Code Cache"
        old = batch / ops.fingerprint(key)
        new = ops.vault_item(batch, key, {"storage": "short-v1", "items": {key: {}}})
        relative = PureWindowsPath("electron-preload") / ("a" * 64 + "_" + "b" * 64)
        self.assertEqual(units(old / relative), 283)
        self.assertEqual(units(new / relative), 223)

    def test_unreadable_long_source_preserved(self):
        self.profile("local-desktop")
        original = put(self.root / "Code Cache/index", b"old")
        failure = OSError("private-path")
        failure.winerror = 206
        with patch.object(ops, "inventory", side_effect=failure):
            plan = self.clean()
        message = plan["skipped"][self.label + "/Code Cache"]
        self.assertIn("过长", message)
        self.assertNotIn("private-path", message)
        self.assertFalse(plan["items"])
        self.assertEqual(original.read_bytes(), b"old")

    def test_long_receipt_and_unknown_storage_refused(self):
        batch = PureWindowsPath("C:/") / ("x" * 220)
        self.assertLess(units(batch / "c000"), 248)
        self.assertGreaterEqual(units(ops.receipt_path(batch, "quarantined")), 248)
        with self.assertRaisesRegex(inventory.Stop, "验收记录"):
            ops.check_windows_paths(PureWindowsPath("C:/Cache"), batch / "c000", 0)
        with self.assertRaises(inventory.Stop):
            ops.vault_item(batch, "key", {"storage": "../unknown", "items": {"key": {}}})


if __name__ == "__main__":
    unittest.main()
