"""仅在临时目录构造报告，替换所有系统环境、代理与进程查询。"""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import care
import handover
import inventory
import privacy
from inspections import CHECKS, evaluate


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    return path


class InspectionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve() / "private-home"
        self.home.mkdir()
        self.layout = inventory.Layout(self.home, "macos", {})
        self.root = self.layout.roots["mac-desktop"][1]
        self.org = self.root / "claude-code-sessions/private-account/private-group"
        self.record = put(self.layout.cli / "projects/private-dir/private-id.jsonl", b"private-record")
        self.index(self.org)
        put(self.org / "archived-sessions.idx", {"v": 1, "archived": ["local_private-one"]})
        put(self.root / "config.json", {"inferenceProvider": "gateway"})
        put(self.root / "GPUCache/private-item", b"private-cache")
        self.a, self.h = self.reports(self.layout)

    def index(self, folder, name="private-one", sid="private-id", **changes):
        row = {"cliSessionId": sid, "isArchived": True, "completedTurns": 2, "cwd": str(self.home)}
        row.update(changes)
        return put(folder / ("local_" + name + ".json"), row)

    def reports(self, layout):
        mac = layout.platform == "macos"
        current = {"fields": [], "endpoints": {}}
        config = {"sources": {"当前进程": current, "登录环境" if mac else "用户环境": current}, "findings": []}
        network = (dict(system_pac_enabled=False, system_proxy_enabled=False, system_loopback=False) if mac else
                   dict(AutoConfigURL_configured=False, ProxyServer_configured=False,
                        AutoConfigURL_loopback=False, ProxyServer_loopback=False))
        with patch.object(care, "process_state", return_value="idle"), \
                patch.object(care, "legacy_network", return_value=network), \
                patch.object(care, "scan", return_value=config), \
                patch.object(Path, "home", return_value=self.home / "unused"):
            audit = care.audit(layout, None)
            other = handover.report(layout)
            other["privacy"] = privacy.review(layout)
        audit["gateway"]["hosts"] = {"status": "ok", "matching_aliases": 0}
        scopes = ("machine", "user") if mac else ("HKLM", "HKCU")
        kinds = ("desktop", "code") if mac else ("desktop", "code", "anthropic")
        policy = {s + "_" + k: {"status": "absent"} for s in scopes for k in kinds}
        if not mac:
            policy["machine_environment"] = {"status": "ok", "categories": []}
        audit["gateway"]["policy"] = policy
        return audit, other

    def checks(self):
        rows = evaluate(self.a, self.h)
        dumped = json.dumps(rows, ensure_ascii=False)
        for secret in ("private-", str(self.home), "GPUCache", "config.json", "jsonl", "local_"):
            self.assertNotIn(secret, dumped)
        return {r["id"]: r for r in rows}

    def expect(self, status, *ids):
        rows = self.checks()
        for key in ids:
            self.assertEqual(rows[key]["status"], status, rows[key])

    def test_schema_stability_and_purity(self):
        before = copy.deepcopy((self.a, self.h))
        rows = evaluate(self.a, self.h)
        self.assertEqual(rows, evaluate(self.a, self.h))
        self.assertEqual(before, (self.a, self.h))
        self.assertEqual(list(CHECKS), ["A%02d" % i for i in range(1, 21)])
        self.assertEqual([row["id"] for row in rows], list(CHECKS))
        for row in rows:
            self.assertEqual(set(row), {"id", "name", "status", "evidence", "next"})
            self.assertEqual(row["name"], CHECKS[row["id"]])
            for field in ("name", "evidence", "next"):
                self.assertRegex(row[field], "[一-龥]")
        self.expect("NA", "A11", "A18")
        self.expect("PASS", *(key for key in CHECKS if key not in ("A11", "A18")))

    def test_missing_or_wrong_types(self):
        for a, h in (({}, {}), (None, None), ([], 99)):
            rows = evaluate(a, h)
            self.assertEqual(len(rows), 20)
            self.assertFalse(any(row["status"] == "PASS" for row in rows))
            self.assertEqual([r["id"] for r in rows if r["status"] == "BLOCK"], ["A08", "A09"])
        self.a["warnings"] = "private-flag"
        self.a["network_observations"]["system_proxy_enabled"] = 0
        self.a["protected"]["profiles"]["mac-desktop"]["unmatched"] = False
        self.a["cache_files"]["private-test"] = -1
        self.a["skipped"] = None
        self.h["privacy"].pop("keychain")
        self.expect("REVIEW", "A01", "A04", "A18", "A19", "A20")
        self.expect("BLOCK", "A08")

    def test_warnings_and_security(self):
        self.a["warnings"] = ["private-root"]
        settings = self.a["settings"]
        settings["sources"].pop("登录环境")
        settings["findings"] = ["private-secret 关闭 TLS", "托管片段目录无法安全读取。"]
        self.expect("REVIEW", "A01", "A02", "A03", "A07")
        self.assertIn("传输或权限 1 条", self.checks()["A03"]["evidence"])

    def test_network_clues_and_uncertainty(self):
        for endpoint in ("http://localhost:3128/pac","https=127.0.0.1:8080","[::1]:8080","127.0.0.2"):
            self.assertTrue(inventory._local_endpoint(endpoint))
        for endpoint in ("localhost.example.com", "https://notlocalhost:8000", "192.0.2.1:8080"):
            self.assertFalse(inventory._local_endpoint(endpoint))
        with patch.object(inventory.subprocess, "check_output",
                          return_value="<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : 127.0.0.1\n}"):
            self.assertEqual(inventory.legacy_network(self.layout), {
                "system_pac_enabled": False, "system_proxy_enabled": True, "system_loopback": True})
        self.a["network_observations"]["system_loopback"] = True
        self.a["gateway"]["hosts"]["matching_aliases"] = 2
        self.expect("REVIEW", "A04", "A05")
        self.a["network_observations"] = {"system_proxy": "unknown"}
        self.a["gateway"]["hosts"] = {"status": "unknown"}
        self.a["gateway"]["policy"] = {"status": "unknown"}
        self.expect("REVIEW", "A04", "A05", "A07")

    def test_library_outer_ok_does_not_hide_missing_selection(self):
        lib = self.root / "configLibrary"
        put(lib / "_meta.json", {"appliedId": "private-active"})
        self.a, self.h = self.reports(self.layout)
        report = self.a["gateway"]["profiles"]["mac-desktop"]["configLibrary"]
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["selected"]["status"], "unresolved")
        self.expect("REVIEW", "A06")
        self.assertIn("选择未解析 1 处", self.checks()["A06"]["evidence"])
        put(lib / "private-active.json", {"inferenceProvider": "gateway"})
        self.a, self.h = self.reports(self.layout)
        self.expect("PASS", "A06")
        self.assertIn("已选中 1 份", self.checks()["A06"]["evidence"])
        report = self.a["gateway"]["profiles"]["mac-desktop"]["configLibrary"]
        report["selected"]["status"] = "unknown"
        self.expect("REVIEW", "A06")
        report["status"] = "partial"
        self.expect("REVIEW", "A06")

    def test_real_empty_record_and_unreadable_index(self):
        self.record.write_bytes(b"")
        self.a, self.h = self.reports(self.layout)
        self.expect("BLOCK", "A08")
        self.assertIn("未对应 1 条", self.checks()["A08"]["evidence"])
        self.record.write_bytes(b"private-new")
        put(self.org / "local_private-invalid.json", b"{")
        self.a, self.h = self.reports(self.layout)
        self.expect("BLOCK", "A08", "A09")
        self.expect("REVIEW", "A10", "A11", "A12", "A13", "A15", "A16")

    def test_mismatched_totals_and_partial_visibility(self):
        self.h["profiles"]["mac-desktop"].pop("accounts")
        self.expect("BLOCK", "A09")
        self.h["profiles"]["mac-desktop"]["accounts"] = 1
        self.a["protected"]["profiles"]["mac-desktop"]["archives"] = 0
        self.expect("BLOCK", "A09")
        self.a["protected"]["profiles"]["mac-desktop"]["archives"] = 1
        self.h["comparison"]["unique_sessions"] += 1
        self.expect("BLOCK", "A09")
        self.h["comparison"].update(unique_sessions=1, status="partial")
        self.h["profiles"]["mac-desktop"].update(status="partial", unknown_locations=1)
        self.expect("REVIEW", "A09", "A10", "A11", "A12", "A13")
        self.a["protected"]["unreadable_locations"] = 1
        self.expect("REVIEW", "A08")
        # 外层路径因保留链接而跳过，未出现索引读取失败。
        self.a["protected"]["profiles"]["mac-gateway"] = dict(indexes=0, unmatched=0, matched=0,
                                                              unreadable=1, archives=0)
        self.h["profiles"]["mac-gateway"] = {"status": "unknown"}
        self.expect("REVIEW", "A08", "A09")

    def test_distinct_accounts_duplicates_and_progress(self):
        alt = self.org.parent.parent / "private-second/private-org"
        self.index(self.org, "private-copy")
        self.index(alt, completedTurns=3, cwd=str(self.home / "private-missing"), isArchived=False)
        self.index(alt, "private-second", "private-unique", isArchived=False)
        put(self.record.parent / "private-unique.jsonl", b"private-text")
        self.a, self.h = self.reports(self.layout)
        self.expect("PASS", "A08")
        self.expect("REVIEW", "A09", "A10", "A11", "A12", "A13")
        self.assertNotIn("BLOCK", [row["status"] for row in self.checks().values()])

    def test_missing_archive_and_unknown_cwd(self):
        self.index(self.org, cwd="//private-host/share")
        put(self.org / "archived-sessions.idx", {"v": 1, "archived": ["local_private-stale"]})
        self.a, self.h = self.reports(self.layout)
        self.expect("REVIEW", "A12", "A13")
        self.assertIn("未知 1 条", self.checks()["A12"]["evidence"])
        self.assertIn("不一致 1 份", self.checks()["A13"]["evidence"])

    def test_sidebar_permissions_tasks_privacy_and_skip(self):
        self.index(self.org, sessionPermissionUpdates=["private-grant"], scheduledTaskId="private-task")
        put(self.root / "claude_desktop_config.json", b"invalid")
        put(self.root / "Cookies", b"private-cookie")
        put(self.root / "Cache/private-file.txt", b"private-file")
        self.a, self.h = self.reports(self.layout)
        self.expect("REVIEW", "A14", "A15", "A16", "A17", "A20")
        self.expect("NA", "A18")
        self.assertIn("未检查", self.checks()["A18"]["evidence"])
        self.assertNotIn("BLOCK", [row["status"] for row in self.checks().values()])

    def test_windows_empty_desktop(self):
        layout = inventory.Layout(self.home, "windows", {"APPDATA": str(self.home / "AppData/Roaming"),
                                                        "LOCALAPPDATA": str(self.home / "AppData/Local")})
        self.a, self.h = self.reports(layout)
        self.expect("NA", "A06", "A08", "A09", "A10", "A11", "A12", "A13", "A14", "A15", "A16", "A19")
        self.expect("PASS", "A02", "A04", "A07")
        self.a["network_observations"]["ProxyServer_loopback"] = True
        self.a["gateway"]["policy"]["machine_environment"]["categories"] = ["proxy"]
        self.expect("REVIEW", "A04", "A07")


if __name__ == "__main__":
    unittest.main()
