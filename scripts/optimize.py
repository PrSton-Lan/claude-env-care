"""Minimal, reversible edits to documented scalar settings. No credentials, URLs or commands."""
import hashlib
import json
import re

from inventory import Stop, safe
from settings_audit import _load, _unique, MAX_BYTES

AREAS = {
    "compaction": ("DISABLE_AUTO_COMPACT", "DISABLE_COMPACT", "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE"),
    "window": ("CLAUDE_CODE_MAX_CONTEXT_TOKENS", "CLAUDE_CODE_DISABLE_UNKNOWN_MODEL_WINDOW_ENFORCEMENT"),
    "output": ("CLAUDE_CODE_MAX_OUTPUT_TOKENS", "MAX_THINKING_TOKENS"),
    "timeout": ("API_TIMEOUT_MS",),
}
CLOUD = {name.lower(): "CLAUDE_CODE_USE_" + name for name in ("BEDROCK", "VERTEX", "FOUNDRY")}
WS = re.compile(r"[ \n\r\t]*")


def members(text, start):
    """Read object member offsets from validated JSON, including escaped key names."""
    decode = json.JSONDecoder().raw_decode
    if text[start] != "{":
        raise Stop("预期 JSON 对象。")
    i = WS.match(text, start + 1).end()
    while text[i] != "}":
        key, key_end = decode(text, i)
        value_start = WS.match(text, WS.match(text, key_end).end() + 1).end()
        _, end = decode(text, value_start)
        yield key, i, value_start, end
        i = WS.match(text, end).end()
        if text[i] == ",":
            i = WS.match(text, i+1).end()


def settings_file(layout):
    if layout.cli != layout.home / ".claude":
        raise Stop("只允许修改默认用户设置。")
    return safe(layout.cli / "settings.json")


def compute(original, areas, keep):
    areas = sorted(set(areas))
    if not set(areas).issubset(AREAS) or (not areas and not keep):
        raise Stop("先指定优化范围。")
    text = original.decode("utf-8")
    data = json.loads(original, object_pairs_hook=_unique)
    if not isinstance(data, dict) or not isinstance(data.get("env"), dict):
        raise Stop("用户设置中没有可优化的 env。")
    env = data["env"]
    requested = {k for a in areas for k in AREAS[a]}
    if keep is not None:
        enabled = {"1", "true", "yes", "on"}
        active = {k for k in CLOUD.values() if str(env.get(k, "")).lower() in enabled}
        if keep not in CLOUD or CLOUD[keep] not in active or len(active) < 2:
            raise Stop("仅处理多个已启用的云服务商开关，保留项必须已启用。")
        if env.get("ANTHROPIC_BASE_URL") or env.get("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"):
            raise Stop("检测到现用网关或宿主管理的配置，请在宿主内确认服务商。")
        requested |= active - {CLOUD[keep]}
    selected = set(env).intersection(requested)
    if not selected:
        raise Stop("未找到指定范围内需要调整的用户设置。")
    for key in selected:
        value = env[key]
        if type(value) not in (bool, int, str) or not re.fullmatch(
                r"(?:[0-9]{1,12}|true|false|on|off|yes|no)", str(value), re.IGNORECASE | re.ASCII):
            raise Stop("设置含非预期的值，已停止以免将敏感内容写进清单。")
    env_start = next(v for k, _, v, _ in members(text, text.index("{")) if k == "env")
    fields = list(members(text, env_start))
    parts = []
    i = offset = 0
    edits = []
    while i < len(fields):
        if fields[i][0] not in selected:
            i += 1
            continue
        first = i
        while i < len(fields) and fields[i][0] in selected:
            i += 1
        lo = fields[first][1]
        if i < len(fields):
            hi = fields[i][1]
        else:
            hi = fields[-1][3]
            if first:
                lo = fields[first-1][3]
        snippet = text[lo:hi]
        if len(snippet) > 4096:
            raise Stop("配置片段过长，保留原文件。")
        parts.append(text[offset:lo])
        edits.append([sum(len(p) for p in parts), snippet])
        offset = hi
    parts.append(text[offset:])
    raw = "".join(parts).encode("utf-8")
    for k in selected:
        del env[k]
    if json.loads(raw, object_pairs_hook=_unique) != data:
        raise Stop("优化影响了无关字段，已停止。")
    return raw, {"areas": areas, "keep_provider": keep, "fields": sorted(selected),
                 "before": hashlib.sha256(original).hexdigest(),
                 "after": hashlib.sha256(raw).hexdigest(), "undo": edits}


def optimize_edit(layout, areas, keep):
    path = settings_file(layout)
    data = _load(path)
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES or json.loads(raw, object_pairs_hook=_unique) != data:
        raise Stop("设置在读取期间变化。")
    new, details = compute(raw, areas, keep)
    return path, new, details


def undo_optimize(layout, plan):
    path = settings_file(layout)
    _load(path)
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != plan["after"]:
        raise Stop("当前设置已改变，停止恢复。")
    text = raw.decode("utf-8")
    if not isinstance(plan["undo"], list) or not 0 < len(plan["undo"]) <= 16:
        raise Stop("恢复记录无效。")
    for offset, snippet in reversed(plan["undo"]):
        if type(offset) is not int or not 0 <= offset <= len(text) or not isinstance(snippet, str) or len(snippet)>4096:
            raise Stop("恢复片段无效。")
        text = text[:offset] + snippet + text[offset:]
    original = text.encode("utf-8")
    if len(original) > MAX_BYTES or hashlib.sha256(original).hexdigest() != plan["before"]:
        raise Stop("恢复后的摘要与原设置不符。")
    again, details = compute(original, plan["areas"], plan["keep_provider"])
    if again != raw or any(plan.get(k) != v for k, v in details.items()):
        raise Stop("无法确认恢复仅涉及指定字段。")
    return path, original
