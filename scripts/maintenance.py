"""Reversible, local-only cache isolation. Nothing in the vault is auto-purged."""
import ctypes
import errno
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone

from inventory import EXTRA_ROOTS, Stop, digest, inventory, process_state, safe, utf16_units
from optimize import optimize_edit, settings_file, undo_optimize
from work_guard import snapshot
from settings_audit import MAX_BYTES, _load


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def binding(layout):
    # Extra Windows candidates are deterministic children of the old Local root.
    # Preserve the original binding for receipts created before they were added.
    roots = {name: str(root) for name, (_, root) in layout.roots.items() if name not in EXTRA_ROOTS}
    return fingerprint([layout.platform, str(layout.home), roots])


def idle(layout):
    if process_state(layout.platform) != "idle":
        raise Stop("Claude 仍在运行或无法确认进程状态。请保存工作并正常退出后重试。")


@contextmanager
def locked(layout):
    vault = safe(layout.vault)
    vault.mkdir(mode=0o700, parents=True, exist_ok=True)
    safe(vault)
    if os.name == "posix" and (vault.stat().st_mode & 0o077 or vault.stat().st_uid != os.getuid()):
        raise Stop("备份目录应为当前用户私有。")
    lock = safe(vault / "lock")
    if lock.exists() and (not stat.S_ISREG(lock.stat().st_mode) or lock.stat().st_nlink != 1):
        raise Stop("锁文件异常。")
    with lock.open("a+b") as f:
        try:
            if os.name == "nt":
                import msvcrt
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise Stop("另一个维护任务正在运行，或无法取得文件锁。") from exc
        yield


def guard_temp(path, tmp, fd):
    """Never populate an unprotected temporary settings file."""
    if os.name == "nt":
        security = ctypes.WinDLL("advapi32", use_last_error=True)
        get_acl = security.GetFileSecurityW
        get_acl.argtypes = (ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_void_p,
                            ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong))
        set_acl = security.SetFileSecurityW
        set_acl.argtypes = (ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_void_p)
        size = ctypes.c_ulong()
        get_acl(str(path), 4, None, 0, ctypes.byref(size))
        if not 0 < size.value <= 1024**2:
            raise Stop("无法读取原设置的访问控制信息。")
        descriptor = ctypes.create_string_buffer(size.value)
        if not get_acl(str(path), 4, descriptor, len(descriptor), ctypes.byref(size)):
            raise Stop("无法读取原设置的访问控制信息。")
        if not set_acl(tmp, 0x80000004, descriptor):  # Protected DACL, no inherited grants.
            raise Stop("无法安全写入临时设置。")
    elif sys.platform == "darwin":
        info = path.stat()
        if info.st_uid != os.getuid() or info.st_gid != os.fstat(fd).st_gid:
            raise Stop("原设置具有不同的属主或群组。")
        for item in (path, tmp):
            try:
                listing = subprocess.check_output(["/bin/ls", "-lde", str(item)],
                    timeout=5, stderr=subprocess.DEVNULL)
            except subprocess.SubprocessError as exc:
                raise Stop("无法确认设置文件的访问控制信息。") from exc
            if len(listing.splitlines()) != 1 or b"+" in listing.split()[0]:
                raise Stop("设置文件具有扩展 ACL，保留原文件。")
        copy = ctypes.CDLL(None, use_errno=True).fcopyfile
        copy.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint)
        with path.open("rb") as source:
            if copy(source.fileno(), fd, None, 4) != 0:  # COPYFILE_XATTR
                raise Stop("无法保留原设置文件的扩展属性。")
        os.fchmod(fd, stat.S_IMODE(info.st_mode))


def replace_file(path, raw, expected=None):
    """Check for intervening changes. Preserve settings permissions."""
    safe(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".env-care-")
    try:
        with os.fdopen(fd, "wb") as f:
            if expected is not None:
                guard_temp(path, tmp, fd)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        if expected is not None and digest(safe(path)) != expected:
            raise Stop("文件在操作期间发生变化。")
        if os.name == "nt" and path.exists():
            fn = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
            fn.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                           ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
            if not fn(str(path), tmp, None, 0, None, None):
                raise ctypes.WinError(ctypes.get_last_error())
        else:
            os.replace(tmp, path)
        if digest(path) != hashlib.sha256(raw).hexdigest():
            raise Stop("文件写入后的校验失败。")
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def move_new(src, dst):
    safe(src)
    safe(dst)
    if dst.exists() or src.lstat().st_dev != dst.parent.stat().st_dev:
        raise Stop("目标已存在或不在同一磁盘，已保留原件。")
    if sys.platform == "darwin":
        fn = ctypes.CDLL(None, use_errno=True).renamex_np
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        if fn(os.fsencode(src), os.fsencode(dst), 4) != 0:  # RENAME_EXCL
            raise OSError(ctypes.get_errno(), "renamex_np")
    else:
        os.rename(src, dst)  # On Windows this always rejects an existing destination.


def check_token(token, plan):
    if not token or not re.fullmatch("[a-f0-9]{16}", token) or not secrets.compare_digest(token, plan["approval"]):
        raise Stop("预览码不匹配或内容已变化，请重新预览。")


def preview(layout, action, details):
    code = fingerprint([binding(layout), action, details])[:16]
    return {"action": action, **details, "approval": code}


SHORT_STORAGE = "short-v1"
WINDOWS_LIMIT = 248
# Fixed-width placeholders for read-only preflight. Recheck real paths before moving.
BATCH_SAMPLE = "20000101T000000Z-0000000000"


def short_slot(index):
    if not 0 <= index < 1000:
        raise Stop("隔离批次项目数超出范围。")
    return f"c{index:03d}"


def receipt_path(batch, status):
    return batch / ("checklist-" + status + ".json")


def check_windows_paths(src, dst, suffix, *, restore=False):
    lengths = {"source_units": utf16_units(src) + suffix, "target_units": utf16_units(dst) + suffix}
    # A new batch must support both directions. Old batches only need a safe destination.
    if lengths["target_units"] >= WINDOWS_LIMIT or (not restore and lengths["source_units"] >= WINDOWS_LIMIT):
        raise Stop(f"Windows 最长路径原位置 {lengths['source_units']}、目标位置 {lengths['target_units']} "
                   f"个 UTF-16 单元，达到 {WINDOWS_LIMIT} 的兼容上限，保留原件。")
    # Longest bookkeeping name in a new batch, including the subsequent restore receipt.
    if not restore and utf16_units(receipt_path(dst.parent, "quarantined")) >= WINDOWS_LIMIT:
        raise Stop("Windows 批次验收记录路径过长，保留原件。")
    return lengths


def cache_plan(layout, groups, profile=None, only=None):
    groups = sorted(set(groups))
    if profile is not None and (profile not in layout.roots or groups != [layout.roots[profile][0]]):
        raise Stop("请指定与范围一致的单个工作区标签。")
    selected = sorted(set(only or ()))
    if selected and (not profile or not {profile + "/" + v for v in selected}.issubset(layout.targets())):
        raise Stop("逐项隔离需要提供有效的单个工作区与缓存项。")
    entries = {}
    skipped = {}
    windows = layout.platform == "windows"
    lengths = {}
    seen = set()
    for name, path in layout.targets().items():
        label, leaf = name.split("/", 1)
        group, root = layout.roots[label]
        if group not in groups or (profile and label != profile):
            continue
        if selected and leaf not in selected:
            continue
        try:
            safe(root)
            if not root.is_dir():
                continue
            if group != "cli" and not any(safe(root / f).is_file() for f in
                                           ("config.json", "Preferences", "claude_desktop_config.json")):
                skipped[label] = "缺少桌面工作区标记"
                continue
            if not safe(path).exists() or path in seen:
                continue
            layout.guard_target(name, path)
            if os.path.ismount(path) or (leaf == "cache/changelog.md") != path.is_file():
                raise Stop("类型异常或挂载点。")
            if not path.is_file() and not path.is_dir():
                raise Stop("类型异常。")
            seen.add(path)
            if windows:
                stats = {}
                item = inventory(path, path_stats=stats)
                target = layout.vault / BATCH_SAMPLE / short_slot(len(entries))
                lengths[name] = check_windows_paths(path, target, stats["suffix_units"])
                entries[name] = item
            else:
                entries[name] = inventory(path)
        except Stop as exc:
            skipped[name] = str(exc)
        except OSError as exc:
            if windows and (getattr(exc, "winerror", None) == 206 or exc.errno == errno.ENAMETOOLONG):
                skipped[name] = "Windows 源路径或文件名过长，读取失败，保留原件。"
            else:
                skipped[name] = "读取失败，可能正在使用。"
    if "cli" in groups and layout.cli != layout.home / ".claude":
        skipped["cli"] = "自定义配置目录只读。"
    for label, (group, _) in layout.roots.items():
        if group in groups and (not profile or label == profile) and not layout.writable(label):
            skipped[label] = "自定义或重定向目录只读。"
    details = {"scope": groups, "profile": profile, "only": selected,
               "items": entries, "skipped": skipped, "bytes": sum(v["bytes"] for v in entries.values())}
    if windows:
        details.update(storage=SHORT_STORAGE, windows_paths=lengths)
    return preview(layout, "clean", details)


def write_manifest(batch, data):
    replace_file(batch / "manifest.json", json.dumps(data, indent=2, ensure_ascii=False).encode())


def begin(layout, plan):
    guard = snapshot(layout)
    batch_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + secrets.token_hex(5)
    batch = layout.vault / batch_id
    batch.mkdir(mode=0o700)
    state = {"version": 1, "batch": batch_id, "root": binding(layout), "status": "pending",
             "plan": plan, "protected_before": guard}
    write_manifest(batch, state)
    return batch, state


def finish(layout, batch, state, status, baseline=None):
    before = state["protected_before"] if baseline is None else baseline
    after = snapshot(layout)
    if after != before:
        raise Stop("工作数据在维护期间发生变化，保留当前文件和批次，请核对。")
    state["status"] = status
    state["protected_after" if baseline is None else "restore_protected"] = after
    write_manifest(batch, state)
    result = verify(layout, batch.name)
    result["work_check"] = {"result": "unchanged", "files": after["files"],
                            "skipped_links": after["skipped_links"], "excluded": after["excluded"]}
    return result


@contextmanager
def recoverable(batch):
    try:
        yield
    except (Stop, OSError, ValueError, KeyError, TypeError, RecursionError, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, Stop) else "操作或复核未完成。"
        raise Stop(f"{reason} 请检查 verify --batch {batch.name}") from exc


BATCH = re.compile(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{10}")


def batches(layout):
    """Find local recovery IDs even when a write was interrupted."""
    vault = safe(layout.vault)
    results = []
    if vault.is_dir():
        for folder in sorted(vault.iterdir(), reverse=True):
            if not BATCH.fullmatch(folder.name):
                continue
            try:
                _, state = read_batch(layout, folder.name)
                status = state["status"]
                if status not in ("pending", "restored", "configured", "quarantined"):
                    raise Stop("未知状态。")
                results.append({"batch": folder.name, "action": state["plan"]["action"], "status": status})
            except (KeyError, ValueError, TypeError, AttributeError, RecursionError, Stop, OSError):
                results.append({"batch": folder.name, "status": "unreadable-or-different-root"})
    return {"batches": results}


def read_batch(layout, name):
    if not BATCH.fullmatch(name):
        raise Stop("无效批次号。")
    batch = safe(layout.vault / name)
    data = _load(batch / "manifest.json")
    if data.get("version") != 1 or data.get("batch") != name or data.get("root") != binding(layout):
        raise Stop("批次来源或配置根不同。请在创建批次的用户环境下恢复。")
    if (not isinstance(data.get("plan"), dict) or
            data.get("status") not in ("pending", "restored", "configured", "quarantined")):
        raise Stop("无效的批次结构。")
    plan = data["plan"].copy()
    code = plan.pop("approval")
    action = plan.pop("action")
    if action not in ("clean", "retain", "optimize") or code != preview(layout, action, plan)["approval"]:
        raise Stop("清单校验失败。")
    if action == "clean" and (not isinstance(plan["items"], dict) or
                             not set(plan["items"]).issubset(layout.targets())):
        raise Stop("清单含白名单外项目。")
    if "storage" in plan and (action != "clean" or layout.platform != "windows"
                              or plan["storage"] != SHORT_STORAGE):
        raise Stop("无法识别隔离区格式，保留原件。")
    return batch, data


def vault_item(batch, name, plan=None):
    if plan is None or "storage" not in plan:
        return batch / fingerprint(name)
    if plan["storage"] != SHORT_STORAGE or name not in plan["items"]:
        raise Stop("无法核对隔离项目。")
    # Always index the entire original plan, even after a partially completed restore.
    return batch / short_slot(sorted(plan["items"]).index(name))


def transfer(layout, batch, entries, restore, plan):
    targets = layout.targets()
    checks = []
    for name, expected in entries.items():
        src, dst = targets[name], vault_item(batch, name, plan)
        layout.guard_target(name, src)
        if restore:
            src, dst = dst, src
        stats = {} if layout.platform == "windows" else None
        if safe(dst).exists() or not safe(dst.parent).is_dir() or inventory(src, path_stats=stats) != expected:
            raise Stop("源内容变化或目标已存在，拒绝覆盖。")
        if src.stat().st_dev != dst.parent.stat().st_dev:
            raise Stop("备份目录与源不在同一磁盘。")
        if stats is not None:
            check_windows_paths(src, dst, stats["suffix_units"], restore=restore)
        checks.append((src, dst, expected))
    idle(layout)
    done = []
    try:
        for src, dst, expected in checks:
            if inventory(src) != expected:
                raise Stop("源内容已变化。")
            move_new(src, dst)
            done.append((src, dst, expected))
            if inventory(dst) != expected:
                raise Stop("移动后的校验失败。")
    except BaseException as exc:
        incomplete = False
        for src, dst, expected in reversed(done):
            try:
                if inventory(dst) != expected:
                    raise Stop("内容已变动。")
                move_new(dst, src)
            except (OSError, Stop):
                incomplete = True
        message = "部分项目需用 verify 检查" if incomplete else "已撤回本次移动"
        raise Stop(f"操作中断，{message}。批次 {batch.name}") from exc


def clean(layout, groups, approval, profile=None, only=None):
    plan = cache_plan(layout, groups, profile, only)
    if not approval:
        return plan
    check_token(approval, plan)
    if not plan["items"]:
        raise Stop("没有可隔离的缓存，请查看跳过原因。")
    idle(layout)
    with locked(layout):
        check_token(approval, cache_plan(layout, groups, profile, only))
        batch, state = begin(layout, plan)
        with recoverable(batch):
            transfer(layout, batch, plan["items"], False, plan)
            return finish(layout, batch, state, "quarantined")


def retention_edit(layout, days, undo=False):
    if layout.cli != layout.home / ".claude":
        raise Stop("自定义配置目录只读。")
    path = safe(layout.cli / "settings.json")
    if not path.is_file():
        raise Stop("未找到用户 settings.json，请先用 Claude Code 完成初始化。")
    data = _load(path)
    original = path.read_bytes()
    if json.loads(original) != data:
        raise Stop("设置文件已变化。")
    key = "cleanupPeriodDays"
    previous = data.get(key)
    if key in data and (type(previous) is not int or previous < 1):
        raise Stop("现有保留期无效，请先处理设置格式。")
    if days is not None and (type(days) is not int or days < 1 or days > 36500):
        raise Stop("请输入 1 至 36500 的整数天数。")
    if not undo and (days is None or days <= (previous if previous is not None else 30)):
        raise Stop("仅支持延长当前用户的历史保留期，缺省按 30 天计算。")
    if days is None:
        data.pop(key, None)
    else:
        data[key] = days
    # Store only the prior non-secret integer. Keep all other JSON bytes identical.
    pattern = rb'("cleanupPeriodDays"\s*:\s*)([0-9]+)'
    if previous is None:
        start = original.index(b"{") + 1
        comma = b"," if len(data) > 1 else b""
        raw = original[:start] + b'"cleanupPeriodDays":' + str(days).encode() + comma + original[start:]
    elif days is None:
        start = original.index(b"{") + 1
        inserted = b'"cleanupPeriodDays":' + str(previous).encode() + (b"," if data else b"")
        if not original[start:].startswith(inserted):
            raise Stop("配置与新增字段的格式不符，已停止恢复。")
        raw = original[:start] + original[start + len(inserted):]
    else:
        if len(re.findall(pattern, original)) != 1:
            raise Stop("同名字段或转义键无法无损改写。")
        raw = re.sub(pattern, lambda match: match[1] + str(days).encode(), original, count=1)
    if len(raw) > MAX_BYTES:
        raise Stop("新设置将超过安全读取上限，保留原文件。")
    if json.loads(raw) != data:
        raise Stop("无法仅修改保留期，已停止。")
    plan = preview(layout, "retain", {"from_days": previous, "to_days": days,
                   "before": hashlib.sha256(original).hexdigest(), "after": hashlib.sha256(raw).hexdigest()})
    return path, raw, plan


def retain(layout, days, approval):
    path, raw, plan = retention_edit(layout, days)
    return configure(layout, path, raw, plan, approval)


def optimize(layout, areas, keep, approval):
    path, raw, details = optimize_edit(layout, areas, keep)
    return configure(layout, path, raw, preview(layout, "optimize", details), approval)


def configure(layout, path, raw, plan, approval):
    if not approval:
        return {k: v for k, v in plan.items() if k != "undo"}
    check_token(approval, plan)
    idle(layout)
    with locked(layout):
        batch, state = begin(layout, plan)
        with recoverable(batch):
            idle(layout)
            replace_file(path, raw, plan["before"])
            return finish(layout, batch, state, "configured")


def verify(layout, name, work=False):
    batch, state = read_batch(layout, name)
    plan = state["plan"]
    report = {"batch": name, "status": state["status"], "items": {}}
    if work:
        before = state.get("protected_before")
        if before is None:
            report["work_check"] = {"result": "no-baseline"}
        else:
            now = snapshot(layout)
            report["work_check"] = {"result": "unchanged" if now == before else "changed-since-batch",
                                    "files": now["files"], "skipped_links": now["skipped_links"],
                                    "excluded": now["excluded"]}
    if plan["action"] in ("retain", "optimize"):
        path = settings_file(layout)
        _load(path)
        current = digest(path)
        report["items"]["settings"] = {plan["before"]: "original", plan["after"]: "configured"}.get(current, "changed")
    else:
        for key, expected in plan["items"].items():
            saved = safe(vault_item(batch, key, plan))
            active = safe(layout.targets()[key])
            if saved.exists():
                if inventory(saved) != expected:
                    result = "damaged"
                elif active.exists():
                    result = "recreated"
                elif not active.parent.is_dir():
                    result = "parent-missing"
                else:
                    result = "quarantined"
            elif active.exists() and inventory(active) == expected:
                result = "original"
            else:
                result = "missing-or-changed"
            report["items"][key] = result
    return report


def restore(layout, name, approval):
    report = verify(layout, name)
    plan = preview(layout, "restore", report)
    if not approval:
        return plan
    check_token(approval, plan)
    idle(layout)
    with locked(layout), recoverable(layout.vault / name):
        batch, state = read_batch(layout, name)
        check_token(approval, preview(layout, "restore", verify(layout, name)))
        previous = state["plan"]
        statuses = set(report["items"].values())
        if statuses == {"original"}:
            return report
        baseline = snapshot(layout)
        if previous["action"] in ("retain", "optimize"):
            if statuses != {"configured"}:
                raise Stop("设置已有后续改动，保留当前版本。")
            if previous["action"] == "retain":
                path, raw, undo = retention_edit(layout, previous["from_days"], undo=True)
                if undo["after"] != previous["before"]:
                    raise Stop("无法精确还原原始设置。")
            else:
                path, raw = undo_optimize(layout, previous)
            idle(layout)
            replace_file(path, raw, previous["after"])
        else:
            if statuses - {"quarantined", "original"}:
                raise Stop("目标已重建、缺失或校验不符，原件留在隔离区，未覆盖。")
            todo = {k: previous["items"][k] for k, v in report["items"].items() if v == "quarantined"}
            transfer(layout, batch, todo, True, previous)
        return finish(layout, batch, state, "restored", baseline)
