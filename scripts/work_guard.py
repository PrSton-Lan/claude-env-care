"""Read-only, content-based comparison of local Claude work stores."""
import hashlib
import json
import os
import stat
import time

from inventory import GROUPS, Stop, safe


_CLI = ("projects", "file-history", "history.jsonl", "history", "paste-cache",
        "image-cache", "plans", "tasks", "memory", "memories", "CLAUDE.md", "MEMORY.md")
_DESKTOP = ("claude-code-sessions", "typed-artifacts", "scratch-workspaces",
            "local-agent-mode-sessions")
# Neither follow paths embedded in session data nor descend into nested stores.
_EXCLUDE = frozenset((
    "vm", "vms", "vm_bundles", "vm-bundles", "vm_data", "vm-data", "vm_images",
    "virtual machines", "configlibrary", "cookies", "plugin-mcp-auth", ".mcp.json",
    ".credentials", "credentials", ".credentials.json", "credentials.json",
    ".claude.json", "claude_desktop_config.json", "settings.json", "settings.local.json",
    ".npmrc", ".netrc", ".ssh", ".aws", ".gnupg", ".git", ".git-credentials",
    "auth.json", "token.json", "tokens.json", "id_rsa", "id_ed25519", ".env",
))
_SKIP_SUFFIXES = (".vhd", ".vhdx", ".vmdk", ".qcow2", ".sparseimage", ".sparsebundle",
                  ".vmwarevm", ".vm", ".raw", ".img", ".keychain-db", ".pem", ".key", ".p12")
_BLOCK = 1024 * 1024
_TIMEOUT = 120
_COUNTS = ("files", "bytes", "skipped_links", "excluded")


def _check_time(deadline):
    if time.monotonic() >= deadline:
        raise Stop("工作数据核验超时，已停止维护。")


def _link(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _identity(info):
    # Windows can infer executable bits from a path extension only on the path-based stat.
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_nlink,
            info.st_size, info.st_mtime_ns)


def _file_hash(path, info, deadline):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    result = hashlib.sha256()
    read = 0
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if _identity(os.fstat(stream.fileno())) != _identity(info):
            raise Stop("工作文件在打开时发生变化，已停止维护。")
        while True:
            _check_time(deadline)
            block = stream.read(_BLOCK)
            if not block:
                break
            result.update(block)
            read += len(block)
        if read != info.st_size or _identity(os.fstat(stream.fileno())) != _identity(info):
            raise Stop("工作文件在读取时发生变化，已停止维护。")
    return result.hexdigest()


def _record(digest, label, relative, kind, content=None):
    # JSON frames arbitrary names (including line breaks) without storing a file list.
    digest.update(json.dumps([label, relative, kind, content], ensure_ascii=True).encode("ascii"))
    digest.update(b"\n")


def _scan(root, label, leaves, counts, digest, deadline):
    # Inspect one ancestor at a time. A missing application or optional store is normal.
    for part in reversed((root, *root.parents)):
        try:
            base = part.lstat()
        except FileNotFoundError:
            return
        if _link(base):
            counts["skipped_links"] += 1
            _record(digest, label, "", "link")
            return
        if not stat.S_ISDIR(base.st_mode):
            raise Stop("工作区目录类型异常，已停止维护。")

    pending = [(root / leaf, None) for leaf in reversed(leaves)]
    while pending:
        _check_time(deadline)
        path, previous = pending.pop()
        if previous is not None:
            if _identity(path.lstat()) != previous:
                raise Stop("核验期间工作目录发生变化，已停止维护。")
            continue
        try:
            info = path.lstat()
        except FileNotFoundError:
            if path.parent == root:
                continue
            raise
        relative = path.relative_to(root).as_posix()
        name = path.name.casefold()
        regular = stat.S_ISREG(info.st_mode)
        if _link(info) or (regular and info.st_nlink > 1):
            counts["skipped_links"] += 1
            _record(digest, label, relative, "link")
        elif (info.st_dev != base.st_dev or name in _EXCLUDE or name.startswith(".env.")
              or name.endswith(_SKIP_SUFFIXES)):
            counts["excluded"] += 1
            _record(digest, label, relative, "excluded")
        elif stat.S_ISDIR(info.st_mode):
            _record(digest, label, relative, "directory")
            pending.append((path, _identity(info)))
            names = []
            with os.scandir(path) as children:
                for entry in children:
                    _check_time(deadline)
                    names.append(entry.name)
            pending.extend((path / name, None) for name in sorted(names, reverse=True))
        elif regular and info.st_nlink == 1:
            content = _file_hash(path, info, deadline)
            _record(digest, label, relative, "file", content)
            counts["files"] += 1
            counts["bytes"] += info.st_size
        else:
            raise Stop("工作数据含特殊文件，已停止维护。")


def project_snapshot(layout, project, expect=None):
    """Hash one explicitly selected local project separately from mutable app stores."""
    forbidden = [layout.home / ".claude", layout.vault, layout.home / ".codex",
                 *(root for _, root in layout.roots.values())]
    if (not safe(project).is_dir() or project == project.parent
            or layout.home.is_relative_to(project) or os.path.ismount(project)
            or any(project.is_relative_to(p) or p.is_relative_to(project) for p in forbidden)):
        raise Stop("请指定单独的本地项目目录，避开卷根、用户根和应用数据目录。")
    if project.name.casefold() in _EXCLUDE or project.name.casefold().endswith(_SKIP_SUFFIXES):
        raise Stop("该类型的目录不在项目核验范围内。")
    counts = dict.fromkeys(_COUNTS, 0)
    digest = hashlib.sha256()
    digest.update(os.fsencode(str(project)))
    before = _identity(project.lstat())
    _scan(project.parent, "project", (project.name,), counts, digest, time.monotonic() + _TIMEOUT)
    if before != _identity(project.lstat()) or not counts["files"]:
        raise Stop("目录发生变化或没有可核验的普通文件。")
    result = dict(counts, sha256=digest.hexdigest())
    if expect is not None and result["sha256"] != expect:
        raise Stop("项目摘要与指定值不符，请保留双方原件并核对变化。")
    return result


def snapshot(layout):
    """Return only fixed group names, counters and SHA-256 values, or fail closed."""
    deadline = time.monotonic() + _TIMEOUT
    if layout.cli is None:
        raise Stop("配置根无法安全解析，已停止工作数据核验。")
    default = layout.home / ".claude"
    roots = {"cli": ("cli", default)}
    if layout.cli != default:
        roots["cli-custom"] = ("cli", layout.cli)
    roots.update((k, v) for k, v in layout.roots.items() if v[0] != "cli")
    groups = {}
    try:
        for group in GROUPS:
            digest = hashlib.sha256()
            counts = dict.fromkeys(_COUNTS, 0)
            seen = set()
            for label, (kind, root) in sorted(roots.items()):
                if group == kind and root not in seen:
                    seen.add(root)
                    leaves = _CLI if kind == "cli" else _DESKTOP
                    _scan(root, label, leaves, counts, digest, deadline)
            groups[group] = dict(counts, sha256=digest.hexdigest())
        _check_time(deadline)
    except OSError:
        raise Stop("读取工作数据失败，已停止维护。请检查访问权限和文件占用。") from None
    total = {key: sum(g[key] for g in groups.values()) for key in _COUNTS}
    data = json.dumps(groups, sort_keys=True, separators=(",", ":")).encode("ascii")
    return dict(total, groups=groups, sha256=hashlib.sha256(data).hexdigest())
