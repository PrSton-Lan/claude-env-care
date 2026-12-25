"""Offline Claude file discovery. Paths for writes come exclusively from this module."""
import csv
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

DESKTOP_CACHE = (
    "Cache", "Cache.noindex", "Code Cache", "GPUCache", "GPUPersistentCache",
    "DawnGraphiteCache", "DawnWebGPUCache", "GraphiteDawnCache",
    "ShaderCache", "GrShaderCache", "DawnCache",
)
CLI_CACHE = ("cache/changelog.md", "cache/model-catalog")
GROUPS = ("desktop", "gateway", "cli")
EXTRA_ROOTS = ("windows-data-flat", "msix-local-data", "windows-anthropic")
PROTECTED_NAMES = frozenset((
    ".claude", ".claude.json", ".credentials.json", ".git", ".mcp.json", "settings.json",
    "settings.local.json", "claude_desktop_config.json", "claude-code-sessions",
    "local-agent-mode-sessions", "paste-cache", "image-cache", "file-history",
    "typed-artifacts", "configlibrary", "cookies", "indexeddb", "local storage",
    ".env", "memory", "memories", "projects", "scratch-workspaces", "vm_bundles",
    "mcp.json", "plugins", "hooks", "skills", "plans", "config.json", "tasks",
))
WORK_EXTENSIONS = frozenset((
    ".jsonl", ".doc", ".docx", ".tex", ".bib", ".pdf", ".ppt", ".pptx", ".odt", ".xlsx",
    ".xls", ".csv", ".ipynb", ".py", ".m", ".pcd", ".ply", ".step", ".mat", ".zip",
    ".jpg", ".jpeg", ".png", ".tiff", ".heic", ".svg", ".txt", ".md", ".pem", ".key",
))


class Stop(Exception):
    """Operator-facing message with no contents of files, keys, or usernames."""


def safe(path):
    """Refuse links, Windows reparse points, and non-absolute paths, including parents."""
    if not path.is_absolute() or ".." in path.parts or str(path).startswith(("//", "\\\\")):
        raise Stop("拒绝相对路径、上级目录或网络共享。")
    for part in reversed((path, *path.parents)):
        try:
            st = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
            raise Stop("发现符号链接或 Windows 重解析点。")
    return path


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def utf16_units(value):
    return len(str(value).encode("utf-16-le", "surrogatepass")) // 2


def inventory(path, *, path_stats=None):
    """Hash relative names, entry kinds and data. No links, mounts or special files."""
    safe(path)
    device = path.lstat().st_dev
    result = hashlib.sha256()
    pending = [path]
    files = size = longest = 0
    while pending:
        node = pending.pop()
        if (node.name.casefold() in PROTECTED_NAMES or
                (node.suffix.casefold() in WORK_EXTENSIONS and
                 not (node == path and node.name == "changelog.md"))):
            raise Stop("缓存内发现可能的会话或用户数据。")
        info = node.lstat()
        if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
                or info.st_dev != device):
            raise Stop("缓存中含链接、重解析点或跨卷目录。")
        if stat.S_ISDIR(info.st_mode):
            content = "directory"
            pending.extend(sorted(node.iterdir(), reverse=True))
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            content = digest(node)
            files += 1
            size += info.st_size
        else:
            raise Stop("发现硬链接或特殊文件。")
        relative = node.relative_to(path).as_posix()
        if path_stats is not None and node != path:
            # Include the separator between the new root and this relative path.
            longest = max(longest, 1 + utf16_units(relative))
        entry = [relative, content]
        result.update(json.dumps(entry, ensure_ascii=True).encode("ascii") + b"\n")
    if path_stats is not None:
        path_stats["suffix_units"] = longest
    return {"files": files, "bytes": size, "sha256": result.hexdigest()}


class Layout:
    def __init__(self, home, platform, env):
        self.home = safe(home)
        self.platform = platform
        self.vault = home / "ClaudeBackups" / "env-care"
        self.cli = home / ".claude"
        self.warnings = []
        custom = env.get("CLAUDE_CONFIG_DIR")
        if custom:
            try:
                self.cli = safe(Path(custom))
            except (OSError, Stop):
                self.cli = None
                self.warnings.append("CLAUDE_CONFIG_DIR 无法安全解析，已跳过该配置根。")
        self.roots = {}
        self.redirected = set()
        if self.cli is not None:
            self.roots["cli"] = ("cli", self.cli)
        if platform == "macos":
            self.add_pair("mac", home / "Library/Application Support")
        elif platform == "windows":
            for key, name in (("APPDATA", "roaming"), ("LOCALAPPDATA", "local")):
                if not env.get(key):
                    self.warnings.append(key + " 缺失，已跳过。")
                    continue
                root = Path(env[key])
                try:
                    safe(root)
                except (OSError, Stop):
                    self.warnings.append(key + " 不安全或不可访问，已跳过。")
                    continue
                self.add_pair(name, root)
                if root != home / "AppData" / name.title():
                    self.redirected.add(name)
                if key == "LOCALAPPDATA":
                    package = root / "Packages/Claude_pzs8sxrjxfjjc/LocalCache"
                    self.add_pair("msix-local", package / "Local")
                    self.add_pair("msix-roaming", package / "Roaming")
                    self.roots["windows-data"] = ("desktop", root / "Claude-Data/claude_pzs8sxrjxfjjc")
                    self.roots["windows-data-flat"] = ("desktop", root / "Claude-Data")
                    self.roots["msix-local-data"] = ("desktop", package / "Local/Claude-Data")
                    self.roots["windows-anthropic"] = ("desktop", root / "AnthropicClaude")
        else:
            raise Stop("仅支持原生 macOS 和 Windows。")

    def add_pair(self, name, root):
        self.roots[name + "-desktop"] = ("desktop", root / "Claude")
        self.roots[name + "-gateway"] = ("gateway", root / "Claude-3p")

    def writable(self, name):
        group, root = self.roots[name]
        if group == "cli":
            return root == self.home / ".claude"
        if self.platform == "windows":
            return ("roaming" if name.startswith("roaming-") else "local") not in self.redirected
        return True

    def guard_target(self, name, path):
        if self.cli is None:
            raise Stop("配置根无法安全解析，暂停隔离。")
        safe(self.cli)
        safe(path)
        if name.split("/", 1)[1] in ("Cache", "Cache.noindex"):
            safe(path.parent / "Cache")
            safe(path.parent / "Cache.noindex")
        # Also handle case-insensitive volumes and aliases of existing directories.
        def key(p):
            import unicodedata
            return tuple(unicodedata.normalize("NFC", x).casefold() for x in p.resolve().parts)
        candidate = key(path)
        for protected in (self.cli, self.home / ".claude", self.vault):
            base = key(safe(protected))
            if (base[:len(candidate)] == candidate or
                    (protected == self.cli and self.cli != self.home / ".claude"
                     and candidate[:len(base)] == base)):
                raise Stop("候选缓存和受保护目录重叠。")

    def targets(self):
        targets = {}
        for name, (group, root) in self.roots.items():
            if self.writable(name):
                for leaf in CLI_CACHE if group == "cli" else DESKTOP_CACHE:
                    targets[name + "/" + leaf] = root / leaf
        return targets


def host_layout():
    return Layout(Path.home(), {"darwin": "macos", "win32": "windows"}.get(sys.platform), os.environ)


def process_state(platform):
    """Check executable names and older Node launchers. Do not output arguments."""
    try:
        if platform == "macos":
            cmd = ["/bin/ps", "-axo", "comm="]
        else:
            cmd = [str(Path(os.environ["SystemRoot"]) / "System32/tasklist.exe"), "/FO", "CSV", "/NH"]
        raw = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=12)
        lines = raw.decode("utf-8", "replace").splitlines()
        if not lines:
            return "unknown"
        if platform == "windows":
            rows = list(csv.reader(lines))
            lines = [row[0] for row in rows if len(row) >= 2 and row[1].isdigit()]
            if not lines:
                return "unknown"
        for line in lines:
            name = line.strip().lower().replace("\\", "/")
            exe = name.rsplit("/", 1)[-1].removesuffix(".exe")
            if (exe in {"claude", "claude-code", "claude-desktop", "claude-3p"}
                    or "/claude.app/" in name or exe.startswith("claude helper")):
                return "running"
        if any(s.strip().lower().replace("\\", "/").rsplit("/", 1)[-1] in
               {"node", "node.exe", "bun", "bun.exe"} for s in lines):
            return node_cli_state(platform)
        return "idle"
    except (OSError, KeyError, csv.Error, subprocess.SubprocessError):
        return "unknown"


def protected_summary(layout):
    """Inspect index metadata only. Never parse JSONL message bodies."""
    transcripts = set()
    unavailable = 0
    pools = {layout.home / ".claude"}
    if layout.cli:
        pools.add(layout.cli)
    for cli in pools:
        try:
            root = safe(cli / "projects")
            if not root.is_dir():
                continue
            for folder in root.iterdir():
                try:
                    if safe(folder).is_dir():
                        for item in folder.glob("*.jsonl"):
                            if safe(item).is_file() and item.stat().st_size:
                                transcripts.add(item.stem)
                except (Stop, OSError):
                    unavailable += 1
        except (Stop, OSError):
            unavailable += 1
    all_ids = set()
    report = {}
    for name, (group, root) in layout.roots.items():
        if group == "cli":
            continue
        counts = {"indexes": 0, "archives": 0, "matched": 0, "unmatched": 0, "unreadable": 0}
        try:
            if not safe(root).is_dir():
                continue
            sessions = safe(root / "claude-code-sessions")
            if sessions.is_dir():
                for account in sessions.iterdir():
                    if not safe(account).is_dir():
                        continue
                    for org in account.iterdir():
                        if not safe(org).is_dir():
                            continue
                        for path in org.glob("local_*.json"):
                            counts["indexes"] += 1
                            try:
                                if not safe(path).is_file() or path.stat().st_size > 16 * 1024**2:
                                    raise Stop("索引过大或类型异常。")
                                row = json.loads(path.read_bytes())
                                if not isinstance(row, dict) or not isinstance(row.get("cliSessionId"), str):
                                    raise Stop("索引格式不同。")
                                sid = row["cliSessionId"]
                                all_ids.add(sid)
                                counts["archives"] += int(row.get("isArchived") is True)
                                counts["matched" if sid in transcripts else "unmatched"] += 1
                            except (Stop, OSError, ValueError, RecursionError):
                                counts["unreadable"] += 1
            counts["protected_stores"] = [n for n in ("local-agent-mode-sessions", "scratch-workspaces",
                "typed-artifacts", "configLibrary", "Local Storage", "IndexedDB") if (root / n).exists()]
        except (Stop, OSError):
            counts["unreadable"] += 1
        report[name] = counts
    return {"profiles": report, "unique_index_ids": len(all_ids),
            "transcript_ids": len(transcripts), "unreadable_locations": unavailable}


def _local_endpoint(value):
    """Classify local endpoints without disclosing addresses, credentials or ports."""
    return bool(re.search(
        r"(?:^|[\s;/=])(?:localhost[.]?|127(?:[.]\d{1,3}){3}|\[::1\]|::1)(?=[:;/\s]|$)",
        value, re.I))


def legacy_network(layout):
    """Read platform proxy indicators without connecting or changing routing."""
    result = {}
    if layout.platform == "macos":
        try:
            raw = subprocess.check_output(["/usr/sbin/scutil", "--proxy"], timeout=8,
                                          stderr=subprocess.DEVNULL, text=True)
            if "<dictionary>" not in raw:
                return {"system_proxy": "unknown"}
            result["system_pac_enabled"] = bool(re.search(r"ProxyAutoConfigEnable\s*:\s*1", raw))
            result["system_proxy_enabled"] = bool(re.search(r"(?:HTTPS?|SOCKS)Enable\s*:\s*1", raw))
            servers = re.findall(r"(?m)^\s*(?:HTTPS?Proxy|SOCKSProxy|ProxyAutoConfigURLString)\s*:\s*(.*)$",raw)
            result["system_loopback"] = any(_local_endpoint(v) for v in servers)
        except (OSError, subprocess.SubprocessError, UnicodeError):
            result["system_proxy"] = "unknown"
    elif sys.platform == "win32":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
                for name in ("AutoConfigURL", "ProxyServer"):
                    try:
                        val = str(winreg.QueryValueEx(key, name)[0])
                    except FileNotFoundError:
                        val = ""
                    result[name + "_configured"] = bool(val)
                    result[name + "_loopback"] = _local_endpoint(val)
        except OSError:
            result["user_proxy"] = "unknown"
    return result


def node_cli_state(platform):
    """Older npm installs run as node. Never return command lines or arguments."""
    if platform == "macos":
        found = subprocess.run(
            ["/usr/bin/pgrep", "-f", r"(node|bun).*(@anthropic-ai/claude-code/|/claude/cli[.]js)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        return {0: "running", 1: "idle"}.get(found.returncode, "unknown")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = (
        "$ErrorActionPreference='Stop'\n"
        "$p=Get-CimInstance Win32_Process -Filter \"Name='node.exe' OR Name='bun.exe'\"\n"
        "if ($p | Where-Object { $_.CommandLine -match '@anthropic-ai[\\\\/]claude-code[\\\\/]|[\\\\/]claude[\\\\/]cli[.]js' }) {exit 21}\n"
        "if ($p | Where-Object { [string]::IsNullOrWhiteSpace($_.CommandLine) }) {exit 22}\n"
        "exit 0"
    )
    result = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
                            timeout=12, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return {21: "running", 0: "idle"}.get(result.returncode, "unknown")
