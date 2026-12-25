"""将两份只读报告转成逐项结论。仅输出固定文字和经过类型检查的计数。"""
from gateway_audit import _ROOTS


def _require(condition):
    if not condition:
        raise ValueError


def _object(value):
    _require(isinstance(value, dict))
    return value


def _strings(value):
    _require(isinstance(value, list) and all(isinstance(v, str) and v for v in value))
    return value


def _number(value):
    _require(type(value) is int and value >= 0)
    return value


def _counts(row, *keys):
    return tuple(_number(row[key]) for key in keys)


def _present(value):
    _require(value in ("present", "absent"))
    return int(value == "present")


def _result(evidence, review=False, applicable=True):
    return ("REVIEW" if review else "PASS" if applicable else "NA"), evidence


def _platform(report):
    _require(report["mode"] == "read-only" and report["platform"] in ("macos", "windows"))
    return report["platform"]


def _profiles(h):
    mac = _platform(h) == "macos"
    rows = _object(h["profiles"])
    _require(set(rows) == {k for k in _ROOTS if k.startswith("mac-") == mac})
    _require(all(r["status"] in ("present", "absent", "partial") for r in rows.values()))
    return {key: r for key, r in rows.items() if r["status"] != "absent"}


def _groups(h):
    _require(h["comparison"]["status"] == "complete")
    groups = []
    for profile in _profiles(h).values():
        _require(profile["status"] == "present" and profile["code_sessions"] in ("present", "absent"))
        _require(_counts(profile, "unreadable", "unknown_locations") == (0, 0))
        groups.extend(_object(profile["organizations"]).values())
    _require(all(_number(g["unreadable"]) == 0 for g in groups))
    return groups


def _roots(a, h):
    _require(_platform(a) == _platform(h))
    warnings = len(_strings(a["warnings"]))
    return _result(f"配置根目录警告 {warnings} 项。", warnings)


def _sources(a, h):
    settings = a["settings"]
    sources = _object(settings["sources"])
    native = "登录环境" if _platform(a) == "macos" else "用户环境"
    missing = len({"当前进程", native} - sources.keys())
    fields = 0
    for source in sources.values():
        fields += len(_strings(source["fields"]))
        for key, value in _object(source["endpoints"]).items():
            _require(key in source["fields"] and value in _ENDPOINTS)
    errors = sum("读取" in f or "仅检查" in f for f in _strings(settings["findings"]))
    return _result(f"已读来源 {len(sources)} 处，识别字段 {fields} 项，缺少环境来源 {missing} 处，"
                   f"读取或截断提示 {errors} 条。", missing or errors)


def _findings(a, h):
    settings = a["settings"]
    notes = _strings(settings["findings"])
    security = sum(any(s in n for s in ("TLS", "HTTP", "权限", "沙箱", "传输保护")) for n in notes)
    auth = sum(any(s in n for s in ("认证", "服务商", "网关")) for n in notes)
    _require(notes or _sources(a, h)[0] == "PASS")
    return _result(f"设置提示 {len(notes)} 条，涉及传输或权限 {security} 条，认证或服务商 {auth} 条。", notes)


def _proxy(a, h):
    row = a["network_observations"]
    _require("system_proxy" not in row and "user_proxy" not in row)
    if _platform(a) == "macos":
        keys = ("system_pac_enabled", "system_proxy_enabled", "system_loopback")
        _require(all(type(row[k]) is bool for k in keys))
        pac, proxy, local = (int(row[k]) for k in keys)
        return _result(f"系统 PAC 启用 {pac} 项，手动代理启用 {proxy} 项，回环地址匹配 {local} 项。", local)
    keys = ("AutoConfigURL_configured", "ProxyServer_configured",
            "AutoConfigURL_loopback", "ProxyServer_loopback")
    _require(all(type(row[k]) is bool for k in keys))
    configured, local = sum(row[k] for k in keys[:2]), sum(row[k] for k in keys[2:])
    return _result(f"用户代理或 PAC 配置 {configured} 项，回环地址匹配 {local} 项。", local)


def _hosts(a, h):
    row = a["gateway"]["hosts"]
    _require(row["status"] == "ok")
    matches = _number(row["matching_aliases"])
    return _result(f"相关域名的本地映射 {matches} 条。", matches)


_ENDPOINTS = ("本机", "内网或保留地址", "Anthropic API", "其他服务")
_CATEGORIES = {
    "inferenceProvider": ("provider", ("网关", "直接 API", "云平台")),
    "deploymentMode": ("deployment", ("第三方", "官方账号", "可选择")),
    "disableDeploymentModeChooser": ("mode_chooser", ("禁用", "未禁用")),
    "inferenceGatewayBaseUrl": ("gateway_endpoint", _ENDPOINTS),
}


def _indicators(row):
    fields = _strings(row["fields"])
    _require(not _number(row.get("other_inference_fields", 0)))
    for field, (name, allowed) in _CATEGORIES.items():
        if field in fields or name in row:
            _require(field in fields and row[name] in allowed)
    _strings(row.get("environment", []))
    if "preferences" in row:
        _indicators(row["preferences"])


def _gateway(a, h):
    gateway = a["gateway"]
    profiles = _object(gateway["profiles"])
    _require(set(profiles) == set(_profiles(h)))
    cli = gateway["cli"]
    if cli["status"] != "absent":
        _require(cli["status"] == "ok")
        _present(cli["primaryApiKey"])
    saved = selected = gateways = unresolved = 0
    for p in profiles.values():
        _require(p["status"] == "ok")
        for key in ("config.json", "claude_desktop_config.json"):
            row = p[key]
            if row["status"] != "absent":
                _require(row["status"] == "ok")
                _indicators(row)
        library = p["configLibrary"]
        if library["status"] == "absent":
            continue
        _require(library["status"] == "ok")
        total, count, unreadable = _counts(library, "saved", "gateway_profiles", "unreadable")
        _require(count + unreadable <= total)
        _strings(library["fields"])
        saved += total
        gateways += count
        choice = library["selected"]
        if choice["status"] == "ok":
            _require(total > unreadable)
            _indicators(choice)
            selected += 1
        elif choice["status"] != "unset":
            unresolved += 1
        _require(library["metadata"] == "ok" and not unreadable
                 and not _number(library.get("other_inference_fields", 0)))
    return _result(f"桌面工作区 {len(profiles)} 个，已保存 {saved} 份，含网关 {gateways} 份，"
                   f"已选中 {selected} 份，选择未解析 {unresolved} 处。", unresolved,
                   bool(profiles) or cli["status"] == "ok")


def _policy(a, h):
    rows = _object(a["gateway"]["policy"])
    if _platform(a) == "macos":
        expected = {s + "_" + k for s in ("machine", "user") for k in ("desktop", "code")}
    else:
        expected = {s + "_" + k for s in ("HKLM", "HKCU") for k in ("desktop", "code", "anthropic")}
        expected.add("machine_environment")
    _require(set(rows) == expected)
    active = 0
    for key, row in rows.items():
        if row["status"] == "absent":
            continue
        _require(row["status"] == "ok")
        if key == "machine_environment":
            active += bool(_strings(row["categories"]))
        else:
            _indicators(row)
            active += 1
    notes = _strings(a["settings"]["findings"])
    sources = _object(a["settings"]["sources"])
    _require("当前进程" in sources and all(isinstance(k, str) for k in sources))
    managed = sum(k.startswith("托管") for k in sources)
    incomplete = sum(n.startswith("托管") and ("读取" in n or "仅检查" in n) for n in notes)
    return _result(f"策略与机器环境已查 {len(rows)} 处，命中 {active} 处，托管设置 {managed} 处，"
                   f"读取或截断提示 {incomplete} 条。", active or managed or incomplete)


def _indexes(a, h):
    report = a["protected"]
    profiles = _object(report["profiles"])
    unique, records, locations = _counts(report, "unique_index_ids", "transcript_ids", "unreadable_locations")
    total = matched = missing = unreadable = 0
    invalid_index = False
    for row in profiles.values():
        count, good, bad, errors = _counts(row, "indexes", "matched", "unmatched", "unreadable")
        total += count
        matched += good
        missing += bad
        unreadable += errors
        # 外层目录链接也会计入 unreadable。只把有索引但未读到的情况算作索引错误。
        invalid_index |= count > good + bad
        if count < good + bad or count > good + bad + errors:
            return "BLOCK", "索引总数与对应明细不一致。"
    evidence = (f"索引 {total} 条，非空记录对应 {matched} 条，未对应 {missing} 条，不可读 {unreadable} 项，"
                f"记录目录读取受限 {locations} 处，唯一索引与非空记录分别为 {unique}、{records} 个。")
    if missing or invalid_index or unique > records or unique > total or (matched and not unique):
        return "BLOCK", evidence
    if unreadable or locations:
        return "REVIEW", evidence
    _require(set(profiles) == set(_profiles(h)))
    return _result(evidence, applicable=total)


def _coverage(a, h):
    _require(_platform(a) == _platform(h))
    if h["comparison"]["status"] == "partial":
        skipped = sum(p["status"] == "unknown" for p in _object(h["profiles"]).values())
        if skipped:
            return "REVIEW", f"有 {skipped} 个工作区位置未读取，档案覆盖不完整。"
    profiles = _profiles(h)
    other = _object(a["protected"]["profiles"])
    comparison = h["comparison"]
    union = _number(comparison["unique_sessions"])
    errors = unknown = gaps = groups = accounts = 0
    mismatch = set(other) != set(profiles) or union != _number(a["protected"]["unique_index_ids"])
    for key, p in profiles.items():
        errors += _number(p["unreadable"])
        unknown += _number(p["unknown_locations"])
        entries = _object(p["organizations"])
        groups += len(entries)
        accounts += _number(p["accounts"])
        if key in other:
            mismatch |= sum(_number(g["indexes"]) for g in entries.values()) != _number(other[key]["indexes"])
            mismatch |= sum(_number(g["archived"]) for g in entries.values()) != _number(other[key]["archives"])
        if comparison["status"] == "complete":
            for row in (p, *entries.values()):
                unique, missing = _counts(row, "unique_sessions", "missing_from_union")
                mismatch |= unique + missing != union
                gaps += int(missing > 0)
    evidence = (f"工作区 {len(profiles)} 个，账号目录 {accounts} 个，组织档案 {groups} 个，会话并集 {union} 个，"
                f"不可读索引 {errors} 条，未知位置 {unknown} 处。")
    if errors or mismatch:
        return "BLOCK", evidence + ("两次统计或档案总数不符。" if mismatch else "")
    if unknown or comparison["status"] != "complete":
        return "REVIEW", evidence + "档案覆盖不完整。"
    _groups(h)
    return _result(evidence + f"与并集有差异的工作区或档案 {gaps} 个。", gaps, groups)


def _duplicates(a, h):
    total = duplicates = 0
    for g in _groups(h):
        count, unique, extra = _counts(g, "indexes", "unique_sessions", "duplicate_indexes")
        _require(count == unique + extra)
        total += count
        duplicates += extra
    return _result(f"索引 {total} 条，同一组织档案内重复 {duplicates} 条。", duplicates, total)


def _progress(a, h):
    _groups(h)
    shared, cross, different, turns, partial = _counts(
        h["comparison"], "shared_sessions", "shared_between_roots", "different_sessions",
        "turn_differences", "partially_comparable")
    _require(max(cross, different, partial) <= shared and turns <= different)
    return _result(f"共享会话 {shared} 个，跨工作区 {cross} 个，完成轮数不同 {turns} 个，"
                   f"元数据不全 {partial} 个。", turns or partial, shared)


def _cwd(a, h):
    present = missing = unknown = unset = 0
    for g in _groups(h):
        values = _counts(g["cwd"], "present", "missing", "unknown", "unset")
        _require(sum(values) == _number(g["indexes"]))
        present += values[0]
        missing += values[1]
        unknown += values[2]
        unset += values[3]
    differences = _number(h["comparison"]["cwd_differences"])
    return _result(f"工作目录可见 {present} 条，缺失 {missing} 条，未知 {unknown} 条，未指定 {unset} 条，"
                   f"共享会话目录不同 {differences} 个。", missing or unknown or unset or differences, present)


def _archive(a, h):
    checked = missing = conflicts = unknown = 0
    for g in _groups(h):
        archived, flags = _counts(g, "archived", "archive_flag_unknown")
        row = g["archive"]
        unknown += flags
        if row["status"] == "absent":
            missing += archived
            if not flags:
                _require(_number(row["unlisted"]) == archived)
        elif row["status"] in ("consistent", "mismatch"):
            checked += 1
            conflicts += int(row["status"] == "mismatch" or any(_counts(row, "unlisted", "stale", "duplicates")))
        else:
            unknown += 1
    differences = _number(h["comparison"]["archive_differences"])
    return _result(f"已比对归档清单 {checked} 份，不一致 {conflicts} 份，缺清单的归档 {missing} 条，"
                   f"未知标记或清单 {unknown} 项，跨档案归档差异 {differences} 个。",
                   missing or conflicts or unknown or differences, checked)


def _sidebar(a, h):
    profiles = _profiles(h)
    fields = sum(_present(p["sidebar"][key]) for p in profiles.values()
                 for key in ("dframe-code-sections", "dframe-group-scopes"))
    return _result(f"已查工作区 {len(profiles)} 个，存在侧栏分组或范围字段 {fields} 项。",
                   applicable=profiles)


def _permissions(a, h):
    modes = refs = total = 0
    for g in _groups(h):
        count, mode, ref = _counts(g, "indexes", "permission_modes", "permission_refs")
        _require(max(mode, ref) <= count)
        modes += mode
        refs += ref
        total += count
    return _result(f"含权限模式 {modes} 条，含工具授权引用 {refs} 条。", refs, total)


def _tasks(a, h):
    groups = _groups(h)
    files = refs = 0
    for g in groups:
        files += _present(g["task_file"])
        refs += _number(g["task_refs"])
    return _result(f"计划任务文件 {files} 份，任务引用 {refs} 条。", files or refs, groups)


def _flags(row):
    if row["status"] == "absent":
        return 0
    _require(row["status"] == "ok")
    return len(_strings(row["present"]))


def _privacy(a, h):
    p = h["privacy"]
    account = _flags(p["cli_state"]) + _flags(p["alternate_cli_state"])
    store = _present(p["cli_credential_file"])
    backup = _present(p["backup_directory"]) + _present(p["existing_handover_backup"])
    _require(set(_object(p["desktop"])) == set(_profiles(h)))
    for row in p["desktop"].values():
        account += _flags(row["account_fields"])
        cookies = row["cookie_store"]
        _require(isinstance(cookies, list) and len(cookies) == 2)
        store += sum(_present(v) for v in (*cookies, row["local_storage"], row["indexed_db"]))
    return _result(f"仅查存在性，账号或认证字段 {account} 项，凭据文件或本地存储 {store} 处，"
                   f"备份目录 {backup} 处。", account or store or backup)


def _boundary(a, h):
    row = h["privacy"]
    _require(all(row[k] == "not-inspected" for k in ("keychain", "remote_sessions", "browser_signin"))
             and row["login_status"] == "not-inferred")
    return "NA", "未检查钥匙串、远端会话及浏览器登录，未判断登录状态。"


def _cache(a, h):
    candidates = _object(a["cache_files"])
    size = _number(a["cache_bytes"])
    files = sum(_number(count) for count in candidates.values())
    _require(not size or files)
    return _result(f"缓存候选 {len(candidates)} 项，共 {files} 个文件，{size} 字节。", applicable=candidates)


def _skipped(a, h):
    skipped = len(_object(a["skipped"]))
    return _result(f"缓存检查跳过 {skipped} 项。", skipped)


_RULES = {
    "A01": ("配置根目录", _roots, "核对目录来源，保留自定义目录和重定向。"),
    "A02": ("设置来源", _sources, "按当前用户复查读取范围及配置格式。"),
    "A03": ("设置与安全提示", _findings, "逐条复核设置提示，优先检查证书、沙箱和权限。"),
    "A04": ("系统代理线索", _proxy, "核对本机代理服务是否符合预期，保持 VPN 和系统设置。"),
    "A05": ("hosts 域名映射", _hosts, "核对映射用途，保留现有网络配置。"),
    "A06": ("网关配置可见性", _gateway, "在客户端核对已选配置，保留现有 API 设置。"),
    "A07": ("托管策略可见性", _policy, "核对组织策略及生效范围，保留托管设置。"),
    "A08": ("索引与非空会话记录", _indexes, "保留原件，复查记录目录、对应关系及可用备份。"),
    "A09": ("档案覆盖范围", _coverage, "核对各档案的独有会话及读取范围，禁止覆盖或自动合并。"),
    "A10": ("同档案重复索引", _duplicates, "逐份核对进度，保留所有版本。"),
    "A11": ("共享会话进度", _progress, "核对共享会话的最后一轮工作，保留不同版本。"),
    "A12": ("会话工作目录", _cwd, "复核本地目录、外置盘及远程位置，保留原链接。"),
    "A13": ("归档清单与标记", _archive, "在原档案核对归档分组，保持索引原样。"),
    "A14": ("侧栏分组字段", _sidebar, "在原工作区核对侧栏显示，保留分组。"),
    "A15": ("权限模式与授权引用", _permissions, "保留现有权限，不跨账号复制授权。"),
    "A16": ("计划任务与引用", _tasks, "核实任务归属，保持任务和启停状态。"),
    "A17": ("本地隐私数据存在性", _privacy, "保留账号、存储和备份，勿读取或复制凭据。"),
    "A18": ("隐私检查边界", _boundary, "将未检查范围单列，勿据此判断登录状态。"),
    "A19": ("缓存候选统计", _cache, "需要维护时仅预览已获授权的候选范围。"),
    "A20": ("缓存跳过项", _skipped, "保留跳过项，核实原因，勿扩大清理范围。"),
}
CHECKS = {code: rule[0] for code, rule in _RULES.items()}


def evaluate(audit, handover):
    """handover 需包含 privacy.review 返回的 privacy。单项缺失不影响其余检查。"""
    rows = []
    for code, (name, check, action) in _RULES.items():
        try:
            status, evidence = check(audit, handover)
        except (KeyError, TypeError, ValueError, RecursionError):
            status = "BLOCK" if code in ("A08", "A09") else "REVIEW"
            evidence = f"{name}所需字段缺失、未知或统计不一致。"
        if status == "BLOCK":
            action = "暂停写入。" + action
        elif status == "PASS" and code in ("A01", "A02", "A03", "A04", "A05", "A07", "A08", "A09",
                                         "A10", "A11", "A12", "A13", "A20"):
            action = "保留现状，继续下一项。"
        elif status == "NA" and code != "A18":
            action = "本次无适用对象，继续下一项。"
        rows.append({"id": code, "name": name, "status": status, "evidence": evidence, "next": action})
    return rows
