"""Offline comparison of Desktop Code indexes. Results contain counts and fixed labels only."""
import json
import os
import re
import stat
from collections import defaultdict
from pathlib import Path

from inventory import Stop, safe


_ERRORS = (OSError, ValueError, RecursionError, Stop)
_LOCAL = re.compile(r"local_[a-zA-Z0-9_-]+")
_SID = re.compile(r"[a-zA-Z0-9_-]{1,256}")
_SIDEBAR = ("dframe-code-sections", "dframe-group-scopes")
_GRANTS = ("sessionPermissionUpdates", "alwaysAllowedReasons", "pendingToolPermissions",
           "cuAllowedApps", "cuGrantFlags", "cuFlagsGrantedAt", "chromePermissionMode")
_FIELDS = dict.fromkeys(("sessionId", "cliSessionId", "cwd", "isArchived", "completedTurns"),
                        "scalar")
_FIELDS.update(dict.fromkeys((*_GRANTS, "permissionMode", "scheduledTaskId", "sshConfig",
                             "wslConfig", "remoteTarget"), "nonempty"))
_STRING = re.compile(r'"[^"\\\x00-\x1f]*(?:\\(?:["\\/bfnrt]|u[\da-fA-F]{4})[^"\\\x00-\x1f]*)*"', re.ASCII)
_ATOM = re.compile(r'null|true|false|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[Ee][+-]?\d+)?', re.ASCII)
_SPACE = re.compile(r'[ \t\n\r]*')


def _select(text, fields):
    """Validate JSON, skipping materialization of messages, settings, grant values and task IDs."""
    pos = 0

    def peek():
        nonlocal pos
        pos = _SPACE.match(text, pos).end()
        return text[pos:pos + 1]

    def consume(char):
        nonlocal pos
        if peek() != char:
            raise ValueError
        pos += 1

    def value(want):
        nonlocal pos
        ch = peek()
        if (isinstance(want, dict) and ch != "{") or (want == "ids" and ch != "["):
            raise ValueError
        if ch in ("[", "{"):
            if want == "scalar":
                raise ValueError
            end = "}" if ch == "{" else "]"
            pos += 1
            selected = [] if want == "ids" else {}
            empty = peek() == end
            if not empty:
                while True:
                    key = None
                    if ch == "{":
                        if peek() != '"':
                            raise ValueError
                        key = value("scalar" if isinstance(want, dict) else None)
                        consume(":")
                    if want == "ids":
                        selected.append(value("scalar"))
                    elif isinstance(want, dict) and key in want:
                        if key in selected:
                            raise ValueError
                        selected[key] = value(want[key])
                    else:
                        value(None)
                    if peek() == end:
                        break
                    consume(",")
            consume(end)
            return selected if want == "ids" or isinstance(want, dict) else not empty
        token = (_STRING if ch == '"' else _ATOM).match(text, pos)
        if not token:
            raise ValueError
        pos = token.end()
        if want == "scalar":
            return json.loads(token.group())
        if want == "nonempty":
            return not any(len(item) == pos - token.start() and text.startswith(item, token.start())
                           for item in ('""', 'null', 'false', '0'))

    result = value(fields)
    if peek():
        raise ValueError
    return result


def _info(home, path):
    # Check each parent first. Never resolve a path provided by the index.
    parts = path.relative_to(home).parts
    if ".." in parts or any(":" in p or p.endswith((" ", ".")) for p in parts):
        raise ValueError
    parent = home
    home_info = safe(home).lstat()
    info = home_info
    for part in parts:
        parent = parent / part
        if os.name == "nt" and (os.path.isreserved(part) if hasattr(os.path, "isreserved")
                                else parent.is_reserved()):
            raise ValueError
        info = parent.lstat()
        if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
                or info.st_dev != home_info.st_dev):
            raise ValueError
    return info


def _probe(home, path, directory=True):
    try:
        info = _info(home, path)
        if directory and stat.S_ISDIR(info.st_mode):
            return "present"
        if not directory and stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            return "present"
    except FileNotFoundError:
        return "absent"
    except _ERRORS:
        pass
    return "unknown"


def _read(home, path, limit=16 * 1024 ** 2):
    info = _info(home, path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
        raise ValueError
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_BINARY", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not os.path.samestat(before, info) or before.st_nlink != 1:
            raise ValueError
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if (len(data) != info.st_size or after.st_size != info.st_size
                or after.st_mtime_ns != info.st_mtime_ns or after.st_nlink != 1):
            raise ValueError
    return data.decode("utf-8-sig")


def _sidebar(home, root):
    try:
        data = _select(_read(home, root / "claude_desktop_config.json"),
                       {"preferences": {"epitaxyPrefs": dict.fromkeys(_SIDEBAR, "present")}})
        prefs = data.get("preferences", {}).get("epitaxyPrefs", {})
        return {key: "present" if key in prefs else "absent" for key in _SIDEBAR}
    except FileNotFoundError:
        return dict.fromkeys(_SIDEBAR, "absent")
    except _ERRORS:
        return dict.fromkeys(_SIDEBAR, "unknown")


def _archive(home, org, archived, incomplete):
    result = {"status": "unknown", "unlisted": None, "stale": None, "duplicates": None}
    try:
        data = _select(_read(home, org / "archived-sessions.idx", 8 * 1024 ** 2),
                       {"v": "scalar", "archived": "ids"})
        if (type(data.get("v")) is not int or data["v"] != 1
                or not isinstance(data.get("archived"), list)):
            return result
        records = data["archived"]
        if any(not isinstance(item, str) or not _LOCAL.fullmatch(item) for item in records):
            return result
        listed = set(records)
        result["duplicates"] = len(records) - len(listed)
        if not incomplete:
            result.update(unlisted=len(archived - listed), stale=len(listed - archived),
                          status="consistent" if listed == archived and not result["duplicates"]
                          else "mismatch")
    except FileNotFoundError:
        result.update(status="absent", unlisted=None if incomplete else len(archived))
    except _ERRORS:
        pass
    return result


def _working_directory(home, row):
    cwd = row.get("cwd")
    if cwd in (None, ""):
        return "unset"
    if (not isinstance(cwd, str) or not cwd.strip() or cwd.startswith(("//", "\\\\"))
            or any(row.get(k) for k in ("sshConfig", "wslConfig", "remoteTarget"))):
        return "unknown"
    status = _probe(home, Path(cwd))
    return "missing" if status == "absent" else status


def _inspect(home, org, profile, label, sessions):
    counts = dict.fromkeys(("indexes", "unreadable", "archived", "archive_flag_unknown",
                            "permission_modes", "permission_refs", "task_refs"), 0)
    counts["cwd"] = dict.fromkeys(("present", "missing", "unknown", "unset"), 0)
    counts["task_file"] = _probe(home, org / "scheduled-tasks.json", False)
    ids, archived = set(), set()
    for path in list(org.iterdir()):
        if not path.name.startswith("local_") or path.suffix != ".json":
            continue
        counts["indexes"] += 1
        try:
            if not _LOCAL.fullmatch(path.stem):
                raise ValueError
            row = _select(_read(home, path), _FIELDS)
            sid = row.get("cliSessionId")
            if (not isinstance(sid, str) or not _SID.fullmatch(sid)
                    or row.get("sessionId", path.stem) != path.stem):
                raise ValueError
        except _ERRORS:
            counts["unreadable"] += 1
            continue
        ids.add(sid)
        flag = row.get("isArchived")
        if flag is True:
            archived.add(path.stem)
        elif flag is not False:
            flag = None
            counts["archive_flag_unknown"] += 1
        counts["cwd"][_working_directory(home, row)] += 1
        counts["permission_modes"] += int(bool(row.get("permissionMode")))
        counts["permission_refs"] += int(any(row.get(k) for k in _GRANTS))
        counts["task_refs"] += int(bool(row.get("scheduledTaskId")))
        turns = row.get("completedTurns")
        if type(turns) is not int or turns < 0:
            turns = None
        cwd = row.get("cwd")
        sessions[sid].append((profile, label, turns, cwd if isinstance(cwd, str) and cwd.strip()
                              else None, flag))
    counts["archived"] = len(archived)
    counts["archive"] = _archive(home, org, archived, counts["unreadable"] or
                                 counts["archive_flag_unknown"])
    counts["unique_sessions"] = len(ids)
    counts["duplicate_indexes"] = counts["indexes"] - counts["unreadable"] - len(ids)
    return counts, ids


def _directories(home, base, profile):
    try:
        entries = sorted(base.iterdir())
    except _ERRORS:
        profile["unknown_locations"] += 1
        return
    for path in entries:
        try:
            info = _info(home, path)
            if stat.S_ISDIR(info.st_mode):
                yield path
        except _ERRORS:
            profile["unknown_locations"] += 1


def _compare(sessions):
    result = dict.fromkeys(("shared_sessions", "shared_between_roots", "different_sessions",
                            "turn_differences", "cwd_differences", "archive_differences",
                            "partially_comparable"), 0)
    result["unique_sessions"] = len(sessions)
    for rows in sessions.values():
        if len({r[:2] for r in rows}) < 2:
            continue
        result["shared_sessions"] += 1
        result["shared_between_roots"] += int(len({r[0] for r in rows}) > 1)
        changed = missing = False
        for i, name in enumerate(("turn_differences", "cwd_differences", "archive_differences"), 2):
            values = {r[i] for r in rows}
            missing |= None in values
            if len(values - {None}) > 1:
                result[name] += 1
                changed = True
        result["partially_comparable"] += int(missing)
        result["different_sessions"] += int(changed)
    return result


def report(layout):
    """Compare organizations against the union of readable CLI session IDs."""
    profiles, groups, sessions = {}, [], defaultdict(list)
    seen = set()
    for name, (kind, root) in layout.roots.items():
        if kind == "cli" or root in seen:
            continue
        seen.add(root)
        home = layout.home
        status = _probe(home, root)
        profile = profiles[name] = {"status": status}
        if status != "present":
            continue
        base = root / "claude-code-sessions"
        profile.update(sidebar=_sidebar(home, root), code_sessions=_probe(home, base),
                       accounts=0, organizations={}, unknown_locations=0, unreadable=0)
        if profile["code_sessions"] == "unknown":
            profile["unknown_locations"] += 1
        root_ids = set()
        if profile["code_sessions"] == "present":
            for account in _directories(home, base, profile):
                profile["accounts"] += 1
                for i, org in enumerate(_directories(home, account, profile), 1):
                    label = "A%d-O%d" % (profile["accounts"], i)
                    try:
                        counts, ids = _inspect(home, org, name, label, sessions)
                    except _ERRORS:
                        profile["unknown_locations"] += 1
                        continue
                    profile["organizations"][label] = counts
                    profile["unreadable"] += counts["unreadable"]
                    root_ids.update(ids)
                    groups.append((counts, ids))
        profile["unique_sessions"] = len(root_ids)
        groups.append((profile, root_ids))
        if profile["unreadable"] or profile["unknown_locations"]:
            profile["status"] = "partial"
    partial = any(p["status"] in ("partial", "unknown") for p in profiles.values())
    if layout.platform == "windows" and not {"roaming-desktop", "local-desktop"} <= profiles.keys():
        partial = True
    comparison = _compare(sessions)
    comparison["status"] = "partial" if partial else "complete"
    for item, ids in groups:
        item["missing_from_union"] = None if partial else len(sessions) - len(ids)
    return {"mode": "read-only", "platform": layout.platform,
            "profiles": profiles, "comparison": comparison}
