"""Gateway audit tests. All paths and OS policy stores are fixtures."""
import json
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from contextlib import nullcontext
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gateway_audit as audit
from inventory import Layout


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    return path


class FixtureRegistry:
    HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER = 1, 2
    REG_SZ, REG_EXPAND_SZ, REG_DWORD = 1, 2, 4
    KEY_READ, KEY_WOW64_64KEY = 0x20019, 0x100

    def __init__(self):
        self.values = {
            (1, r"SOFTWARE\Policies\Claude"): {
                "inferenceProvider": ("gateway", 1),
                "inferenceGatewayApiKey": ("SENSITIVE", 1),
                "inferenceSENSITIVE": ("SENSITIVE", 1),
                "deploymentMode": ("3p", 1), "SENSITIVE": ("SENSITIVE", 1)},
            (2, r"SOFTWARE\Policies\Claude"): {"deploymentMode": ("1p", 1)},
            (2, r"SOFTWARE\Policies\Anthropic"): {"inferenceGatewayApiKey": ("SENSITIVE", 1)},
            (1, r"SOFTWARE\Policies\ClaudeCode"): {
                "Settings": ('{"env":{"ANTHROPIC_AUTH_TOKEN":"SENSITIVE"}}', 2)},
            (1, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"): {
                "HTTPS_PROXY": ("SENSITIVE", 1), "ANTHROPIC_BASE_URL": ("SENSITIVE", 1),
                "ANTHROPIC_API_KEY": ("SENSITIVE", 1), "NODE_EXTRA_CA_CERTS": ("SENSITIVE", 1)}
        }

    def OpenKey(self, hive, path, reserved, access):
        if access != self.KEY_READ | self.KEY_WOW64_64KEY or reserved != 0:
            raise AssertionError("应使用只读权限")
        if (hive, path) not in self.values:
            raise FileNotFoundError
        return nullcontext(self.values[hive, path])

    def QueryInfoKey(self, key):
        return 0, len(key), 0

    def QueryValueEx(self, key, name):
        if name not in key:
            raise FileNotFoundError
        return key[name]

    def EnumValue(self, key, index):
        name = list(key)[index]
        return name, *key[name]


class GatewayTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.home = Path(holder.name).resolve() / "SENSITIVE 用户"
        self.home.mkdir()
        self.mac = Layout(self.home, "macos", {})
        self.win = Layout(self.home, "windows", {
            "APPDATA": str(self.home / "AppData/Roaming"),
            "LOCALAPPDATA": str(self.home / "AppData/Local")})
        fake = patch.object(Path, "home", return_value=self.home / "unused")
        fake.start()
        self.addCleanup(fake.stop)

    def check_private(self, report):
        result = json.dumps(report, ensure_ascii=False)
        for token in ("sensitive", "12345678", "127.0.0.1", "用户", "private.example", str(self.home)):
            self.assertNotIn(token.lower(), result.lower())

    def test_saved_and_selected_profiles(self):
        root = self.mac.roots["mac-gateway"][1]
        normal = self.mac.roots["mac-desktop"][1]
        folder = root / "configLibrary"
        chosen = "12345678-1234-4234-aaaa-123456789abc"
        put(normal / "config.json", {"deploymentMode": "1p", "SENSITIVE": "SENSITIVE"})
        put(root / "claude_desktop_config.json", {
            "deploymentMode": "3p", "mcpServers": {"SENSITIVE": {"inferenceProvider": "gateway"}}})
        put(folder / "_meta.json", {"appliedId": chosen, "entries": [{"id": "SENSITIVE"}]})
        put(folder / (chosen + ".json"), {
            "inferenceProvider": "gateway", "inferenceModels": ["SENSITIVE", "SENSITIVE"],
            "inferenceGatewayBaseUrl": "http://SENSITIVE@127.0.0.1:3000/secret",
            "inferenceGatewayApiKey": "SENSITIVE", "inferenceSENSITIVE": "SENSITIVE"})
        put(folder / "SENSITIVE.json", {"inferenceProvider": "bedrock"})
        put(folder / "exported.json", {"inferenceProvider": "gateway"})
        put(self.home / ".claude.json", {"primaryApiKey": "SENSITIVE"})
        before = {p: p.read_bytes() for p in self.home.rglob("*") if p.is_file()}
        report = audit.scan_gateway(self.mac)
        self.assertEqual(before, {p: p.read_bytes() for p in self.home.rglob("*") if p.is_file()})
        self.check_private(report)
        profiles = report["profiles"]
        self.assertEqual(profiles["mac-desktop"]["config.json"]["deployment"], "官方账号")
        config = profiles["mac-gateway"]["claude_desktop_config.json"]
        self.assertEqual(config["fields"], ["deploymentMode"])
        library = profiles["mac-gateway"]["configLibrary"]
        self.assertEqual((library["saved"], library["gateway_profiles"]), (2, 1))
        selected = library["selected"]
        self.assertEqual(selected["provider"], "网关")
        self.assertEqual(selected["gateway_endpoint"], "本机")
        self.assertEqual(selected["model_count"], 2)
        self.assertEqual(selected["other_inference_fields"], 1)
        self.assertEqual(report["cli"]["primaryApiKey"], "present")
        self.assertEqual(report["hosts"]["status"], "unknown")
        self.assertEqual(report["policy"]["status"], "unknown")

    def test_windows_profiles_and_bad_data(self):
        for name in ("roaming-desktop", "local-gateway", "msix-local-gateway", "msix-roaming-desktop",
                     "windows-data-flat", "msix-local-data", "windows-anthropic"):
            root = self.win.roots[name][1]
            put(root / "config.json", {"inferenceProvider": "SENSITIVE",
                                       "inferenceGatewayBaseUrl": "https://private.example/SENSITIVE"})
            put(root / "claude_desktop_config.json", b'{"a":1,"a":2}')
            put(root / "configLibrary/_meta.json", {"appliedId": "../SENSITIVE"})
            put(root / "SENSITIVE.json", {"inferenceProvider": "gateway"})
        put(self.home / ".claude.json", {"mcpServers": {"primaryApiKey": "SENSITIVE"}})
        report = audit.scan_gateway(self.win)
        self.check_private(report)
        self.assertEqual(report["cli"]["primaryApiKey"], "absent")
        self.assertEqual(len(report["profiles"]), 7)
        for profile in report["profiles"].values():
            self.assertEqual(profile["config.json"]["provider"], "未知")
            self.assertEqual(profile["claude_desktop_config.json"]["status"], "unknown")
            self.assertEqual(profile["configLibrary"]["selected"]["status"], "unresolved")
            self.assertEqual(profile["configLibrary"]["saved"], 0)

    def test_link_and_oversize(self):
        root = self.mac.roots["mac-gateway"][1]
        original = put(root / "SENSITIVE.json", {"inferenceProvider": "gateway"})
        put(root / "config.json", b" " * (audit.MAX_BYTES + 1))
        try:
            os.link(original, root / "claude_desktop_config.json")
        except OSError:
            self.skipTest("该临时卷不支持硬链接")
        profile = audit.scan_gateway(self.mac)["profiles"]["mac-gateway"]
        self.assertEqual(profile["claude_desktop_config.json"]["status"], "unknown")
        self.assertEqual(profile["config.json"]["status"], "unknown")

    def test_linked_library(self):
        root = self.mac.roots["mac-gateway"][1]
        put(root / "elsewhere/_meta.json", {"appliedId": "SENSITIVE"})
        try:
            (root / "configLibrary").symlink_to(root / "elsewhere", target_is_directory=True)
        except OSError:
            self.skipTest("临时目录不允许创建符号链接")
        report = audit.scan_gateway(self.mac)
        self.assertEqual(report["profiles"]["mac-gateway"]["configLibrary"]["status"], "unknown")

    def test_host_aliases(self):
        sample = ("# 127.0.0.1 claude.ai\n"
                  "0.0.0.0 Foo.CLAUDE.AI. example.com api.anthropic.com # claude.com\n"
                  "::1 claude.com notclaude.ai test.claude.ai.invalid badanthropic.com\n"
                  "0.0.0.0 *.claude.ai https://api.anthropic.com ..claude.com\n"
                  "invalid claude.ai\n127.0.0.1 SENSITIVE.claudeusercontent.com\n")
        for encoding in ("utf-8-sig", "utf-16"):
            path = put(self.home / "hosts", sample.encode(encoding))
            self.assertEqual(audit._hosts(path), {"matching_aliases": 4})
        self.assertEqual(audit._inspect(audit._hosts, put(path, b"\x81"))["status"], "unknown")

    def test_mac_managed(self):
        root = self.home / "Managed Preferences"
        put(root / "com.anthropic.claudefordesktop.plist", plistlib.dumps(
            {"inferenceGatewayApiKey": "SENSITIVE", "inferenceProvider": "gateway"}, fmt=plistlib.FMT_BINARY))
        put(root / "SENSITIVE/com.anthropic.claudecode.plist", plistlib.dumps(
            {"env": {"ANTHROPIC_API_KEY": "SENSITIVE"}, "forceLoginGatewayUrl": "SENSITIVE"}))
        put(root / "com.anthropic.claudecode.plist", b"invalid")
        report = audit._mac_policy(root, "SENSITIVE")
        self.check_private(report)
        self.assertEqual(report["machine_desktop"]["provider"], "网关")
        self.assertEqual(report["machine_code"]["status"], "unknown")
        self.assertEqual(report["user_code"]["environment"], ["credential"])
        self.assertEqual(report["user_desktop"]["status"], "absent")

    def test_windows_registry(self):
        reg = FixtureRegistry()
        report = audit._windows_policy(reg)
        self.check_private(report)
        self.assertEqual(report["HKLM_desktop"]["provider"], "网关")
        self.assertEqual(report["HKLM_desktop"]["other_inference_fields"], 1)
        self.assertEqual(report["HKCU_desktop"]["deployment"], "官方账号")
        self.assertEqual(report["HKCU_anthropic"]["fields"], ["inferenceGatewayApiKey"])
        self.assertEqual(report["HKLM_code"]["environment"], ["credential"])
        self.assertEqual(report["HKCU_code"]["status"], "absent")
        self.assertEqual(report["machine_environment"]["categories"], ["gateway", "credential", "proxy", "tls"])
        with patch.object(reg, "OpenKey", side_effect=PermissionError("SENSITIVE")):
            denied = audit._windows_policy(reg)
        self.check_private(denied)
        self.assertTrue(all(source == {"status": "unknown"} for source in denied.values()))

    def test_native_windows_dispatch_with_fake_registry_and_hosts(self):
        put(self.home / "System32/drivers/etc/hosts", b"::1 api.anthropic.com\n")
        with patch.object(Path, "home", return_value=self.home), patch.object(sys, "platform", "win32"), \
                patch.dict(sys.modules, {"winreg": FixtureRegistry()}), \
                patch.dict(os.environ, {"SystemRoot": str(self.home)}):
            report = audit.scan_gateway(self.win)
        self.check_private(report)
        self.assertEqual(report["hosts"]["matching_aliases"], 1)
        self.assertEqual(report["policy"]["HKLM_desktop"]["provider"], "网关")

    def test_malformed_metadata_is_not_a_selection(self):
        folder = self.mac.roots["mac-gateway"][1] / "configLibrary"
        put(folder / "_meta.json", b'{"appliedId":"SENSITIVE", "appliedId": "SENSITIVE"}')
        put(folder / "12345678-1234-4234-aaaa-123456789abc.json", {
            "inferenceProvider": "gateway", "disableDeploymentModeChooser": True})
        put(folder / "aaaaaaaa-1234-4234-aaaa-123456789abc.json", b"[]")
        report = audit.scan_gateway(self.mac)
        self.check_private(report)
        library = report["profiles"]["mac-gateway"]["configLibrary"]
        self.assertEqual(library["metadata"], "unknown")
        self.assertEqual(library["selected"], {"status": "unknown"})
        self.assertEqual((library["saved"], library["gateway_profiles"], library["unreadable"]), (2, 1, 1))


if __name__ == "__main__":
    unittest.main()
