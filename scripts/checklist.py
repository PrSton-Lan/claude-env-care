"""One ordered checklist for inspection, guarded maintenance and recovery. Python 3.9+."""
import json
import os
from pathlib import Path
import subprocess
import sys

import inspections
import maintenance as ops
from inventory import Stop, safe
from settings_audit import _load
from work_guard import snapshot, project_snapshot

SCHEMA = 3
MIN_TESTS = 103
LABEL = {"PASS": "通过", "REVIEW": "待核实", "BLOCK": "阻断", "NA": "不适用或未检查"}
INSPECT = tuple("A%02d" % n for n in range(1, 21))
FIRST = {"S01": "本机临时目录自检", "S02": "Claude 进程状态"}
LAST = {
    "P01": "内置工作文件摘要", "P02": "内置核验覆盖范围", "P03": "指定项目文件",
    "P04": "操作范围与预览", "P05": "写入确认与预览一致性",
    "V01": "逐项核对实际变更", "V02": "核对会话与工作文件", "V03": "核对指定项目",
    "V04": "核对索引、网关与系统代理线索", "V05": "维护记录与中断恢复",
    "M01": "客户端实际显示与输入框", "M02": "实际模型和请求路径",
}
ORDER = tuple(FIRST) + INSPECT + tuple(LAST)
EXCEPT = (Stop, OSError, ValueError, LookupError, TypeError, RecursionError, AttributeError,
          subprocess.SubprocessError, OverflowError)
FIELDS = {"id", "name", "status", "evidence", "next"}


def row(key, status, evidence, todo):
    return {"id": key, "name": (FIRST | LAST)[key], "status": status,
            "evidence": evidence, "next": todo}


def validate(items, ids=ORDER):
    if tuple(inspections.CHECKS) != INSPECT:
        raise Stop("缺少检查定义，请恢复完整技能包。")
    names = {**FIRST, **inspections.CHECKS, **LAST}
    if not isinstance(items, list) or len(items) != len(ids):
        raise Stop("检查数量不符，禁止执行或报告完成。")
    for key, r in zip(ids, items):
        if (not isinstance(r, dict) or set(r) != FIELDS or
                not all(isinstance(v, str) and v.strip() for v in r.values()) or
                r["id"] != key or r["name"] != names[key] or r["status"] not in LABEL):
            raise Stop("检查项缺失、重复、顺序错误或缺少证据，请重新检查。")


def self_check():
    try:
        p = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("selftest.py")),
                            "--json"], stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
        s = json.loads(p.stdout)
        total, skipped, failed = s["total"], s["skipped"], s["failed"]
        if (p.returncode or type(total) is not int or total < MIN_TESTS or failed != []
                or not isinstance(skipped, list) or len(skipped) >= total):
            raise ValueError
        return row("S01", "REVIEW" if skipped else "PASS",
                   f"{total} 项中通过 {total-len(skipped)} 项，跳过 {len(skipped)} 项。",
                   "运行 selftest.py 查看跳过原因，勿把跳过项算作通过。" if skipped else "继续检查。")
    except EXCEPT:
        return row("S01", "BLOCK", "自检失败、超时或测试数量不足。",
                   "仅运行同目录 selftest.py 定位错误，暂不写入。")


def capture(layout, project, audit_fn, handover_fn, test_result):
    try:
        project_ok = project is None or safe(project).is_dir()
    except EXCEPT:
        project_ok = False
    info = audit_fn(layout, project if project_ok else None)
    handover = handover_fn(layout)
    checks = inspections.evaluate(info, handover)
    validate(checks, INSPECT)
    process = info.get("process_check")
    idle = process == "idle"
    rows = [test_result, row("S02", "PASS" if idle else "BLOCK",
            {"running": "检测到 Claude 正在运行。", "idle": "未检测到已知 Claude 进程。"}.get(
                process, "无法确认进程状态。"),
            "继续检查。" if idle else "只读检查可继续。写入前保存工作并正常退出 Claude，再重新预览。")]
    rows.extend(checks)
    # Keep only digests in the receipt, never a project path or raw identity fields.
    marks = {k: ops.fingerprint(info[k]) for k in ("protected", "gateway", "network_observations")}
    marks["indexes"] = ops.fingerprint(handover)
    marks["project"] = None
    marks["project_root"] = None
    marks["work"] = None
    try:
        w = snapshot(layout)
        marks["work"] = w["sha256"]
        n = w["files"]
        rows.append(row("P01", "PASS" if n else "REVIEW", f"读取 {n} 个文件，{w['bytes']} 字节。",
                        "保留摘要用于复查。" if n else "未找到工作文件，请核对实际工作区，勿声称已验证历史。"))
        s, e = w["skipped_links"], w["excluded"]
        rows.append(row("P02", "REVIEW" if s or e else "PASS", f"跳过链接 {s}，排除项 {e}。",
                        "报告未覆盖范围，不跟随链接。" if s or e else "仅覆盖内置工作目录。"))
    except EXCEPT:
        rows.extend([row("P01", "BLOCK", "工作摘要读取失败。", "运行 snapshot 核对目录及文件占用。"),
                     row("P02", "NA", "未取得工作摘要。", "先解决 P01。")])
    if project is None:
        rows.append(row("P03", "NA", "没有指定外部项目。", "若用户指定了项目，带 --project 重新运行。"))
    else:
        try:
            if not project_ok:
                raise Stop("所选项目不可用。")
            p = project_snapshot(layout, project)
            marks["project"] = p["sha256"]
            marks["project_root"] = ops.fingerprint(os.path.normcase(str(project)))
            omitted = p["skipped_links"] + p["excluded"]
            rows.append(row("P03", "REVIEW" if omitted else "PASS",
                            f"读取 {p['files']} 个项目文件，未覆盖 {omitted} 项。",
                            "仅核验已读取文件，保持项目路径相同。"))
        except EXCEPT:
            rows.append(row("P03", "BLOCK", "指定项目无法核验。", "核对路径或挂载状态，禁止删掉项目参数后重试。"))
    return rows, marks


def describe(action, plan):
    if action == "clean":
        details = {"targets": sorted(plan["items"]), "skipped": sorted(plan["skipped"]),
                   "bytes": plan["bytes"]}
        if "windows_paths" in plan:
            details.update(storage=plan["storage"], windows_paths=plan["windows_paths"],
                           skipped_reasons=plan["skipped"])
        return details
    if action == "optimize":
        return {"fields": plan["fields"], "keep_provider": plan["keep_provider"]}
    if action == "retain":
        return {"from_days": plan["from_days"], "to_days": plan["to_days"]}
    return {"batch": plan["batch"], "items": plan["items"]}


def target_row(action, plan, args):
    if action == "clean":
        keys = sorted(plan["items"])
        skipped = len(plan["skipped"])
        missing = set(args.only or []) - {k.split("/", 1)[1] for k in keys}
        if not keys or missing:
            return row("P04", "BLOCK", "指定缓存为空或部分指定项不可用。", "核对工作区和跳过原因，保留原件，不手动搬移。")
        path_note = ""
        if plan.get("windows_paths"):
            longest = max(p["target_units"] for p in plan["windows_paths"].values())
            path_note = f"Windows 短目录已启用，最长隔离路径为 {longest} 个 UTF-16 单元。"
        return row("P04", "REVIEW" if skipped else "PASS",
                   f"拟隔离 {len(keys)} 项，{plan['bytes']} 字节，跳过 {skipped} 项。" + path_note,
                   "逐项核对 targets，只执行授权范围。")
    if action == "restore":
        states = set(plan["items"].values())
        if not states or states == {"original"} or not (states == {"configured"} or
                states.issubset({"quarantined", "original"})):
            return row("P04", "BLOCK", "已恢复、状态冲突或目标不完整。", "运行 verify 核实，保留新旧数据。")
        return row("P04", "PASS", "已检查恢复目标。", "只恢复选定批次。")
    if action == "optimize":
        return row("P04", "PASS", f"拟撤销 {len(plan['fields'])} 项覆盖。", "逐项核对 fields，保留用户有意设置的值。")
    return row("P04", "PASS", f"拟将用户历史保留期延长到 {plan['to_days']} 天。", "确认允许延长保留期。")


def skip_post():
    return [row(k, "NA", "本次未执行写入或指定核验批次。", "不要报告已修改或已恢复。")
            for k in LAST if k.startswith("V")]


def manual():
    return [row("M01", "NA", "离线脚本未打开客户端。", "若需界面验收，在现有会话核对原目录、最后进度和输入框。"),
            row("M02", "NA", "离线脚本未发送请求。", "配置检查不证明请求路径。未经授权不要发送测试消息。")]


def report(rows, phase, batch=None, details=None, approval=None):
    rows = rows + manual()
    validate(rows)
    by_status = {s: [r["id"] for r in rows if r["status"] == s] for s in LABEL}
    stop = bool(by_status["BLOCK"])
    outcome = "BLOCKED" if stop else "REVIEW" if by_status["REVIEW"] else "CHECKED"
    decision = "STOP" if stop else ("CHECK_AUTHORIZATION" if phase == "preview" else "REPORT")
    result = {"schema": SCHEMA, "phase": phase, "result": outcome, "decision": decision,
              "written": phase == "applied", "total": len(ORDER),
              "counts": {s: len(ids) for s, ids in by_status.items()},
              "blocked": by_status["BLOCK"], "review": by_status["REVIEW"],
              "not_checked": by_status["NA"], "checks": rows}
    if batch:
        result["batch"] = batch
    if details is not None:
        result["scope"] = details
    if approval and not stop:
        result["approval"] = approval
    if stop:
        result["next"] = ("停止进一步写入，先核对 " + "、".join(result["blocked"]) +
                          ("。已写入，保留现场及批次号。" if phase == "applied" else "。本次未写入。"))
    elif phase == "preview":
        result["next"] = "尚未写入。先核对范围和授权。已有明确授权时，原命令末尾追加 --approve " + approval
    else:
        result["next"] = ("逐项汇报待核实和未检查项，不得宣称全部通过。" if by_status["REVIEW"]
                          else "仅报告实际核验的内容，列出未检查项。")
    return result


def checks_after(layout, batch, before, now, expected, *, later=False):
    outcome = ops.verify(layout, batch)
    items = outcome["items"]
    correct = {"quarantined":"quarantined", "configured":"configured", "restored":"original"}.get(expected)
    mismatch = sum(v != correct for v in items.values())
    ok = bool(items) and correct is not None and outcome["status"] == expected and mismatch == 0
    rows = [row("V01", "PASS" if ok else "BLOCK",
                f"批次状态 {outcome['status']}，共 {len(items)} 项，异常 {mismatch} 项。",
                "核对逐项结果。" if ok else "保留原件和新版本，禁止强制覆盖或重试。")]
    for key, fields in (("V02", ("work",)), ("V03", ("project",)),
                        ("V04", ("protected", "gateway", "network_observations", "indexes"))):
        if before is None:
            rows.append(row(key, "NA", "原批次无对应的逐项基线。", "不可追认通过，另查已有备份。"))
            continue
        if key == "V03" and before["project"] is None:
            rows.append(row(key, "NA", "维护前未指定外部项目。", "不能补报项目未改变。"))
            continue
        changed = [k for k in fields if not before.get(k) or before[k] != now[k]]
        if key == "V03" and (now["project"] is None or now["project_root"] != before["project_root"]):
            rows.append(row(key, "BLOCK", "缺少原项目、项目不同或未取得摘要。", "用原 --project 参数复核。"))
        elif changed:
            rows.append(row(key, "REVIEW" if later else "BLOCK",
                            "与基线不同的类别有 " + "、".join(changed) + "。",
                            "保留现状，核实正常新增工作和变更来源，不要自动回滚。"))
        else:
            rows.append(row(key, "PASS", "已核验部分与本次维护前一致。", "保留未覆盖范围说明。"))
    return rows, items


def store_receipt(layout, batch, expected, before, pre_rows, result):
    folder, state = ops.read_batch(layout, batch)
    if state["status"] != expected:
        raise Stop("批次状态在写入验收记录前发生变化。")
    path = safe(ops.receipt_path(folder, expected))
    record = {"version": SCHEMA, "batch": batch, "status": expected, "before": before,
              "preflight": pre_rows, "report": result}
    raw = json.dumps({"record":record, "digest":ops.fingerprint(record)}, ensure_ascii=False,
                     indent=2).encode("utf-8")
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    if path.read_bytes() != raw:
        raise Stop("验收记录复读失败。")


def previous(layout, batch):
    folder, state = ops.read_batch(layout, batch)
    status = state["status"]
    path = safe(ops.receipt_path(folder, status))
    if not path.exists() or status == "pending":
        return status, None, row("V05", "REVIEW" if status != "pending" else "BLOCK",
                                 "缺少逐项记录或操作曾中断。", "保留原件，用 verify --work 核对批次。")
    data = _load(path)
    saved = data["record"]
    if (ops.fingerprint(saved) != data["digest"] or saved["version"] != SCHEMA
            or saved["status"] != status or saved["batch"] != batch):
        raise Stop("逐项验收记录不匹配。")
    validate(saved["preflight"], ORDER[:ORDER.index("V01")])
    validate(saved["report"]["checks"])
    if (saved["report"]["batch"] != batch or saved["report"]["phase"] != "applied"
            or any(r["status"] == "BLOCK" for r in saved["report"]["checks"])):
        return status, saved["before"], row("V05", "BLOCK", "维护当时的验收存在阻断项。", "核对原记录并保留现场。")
    return status, saved["before"], row("V05", "PASS", "批次和逐项记录校验一致。", "以当前复查结果为准。")


def execute(layout, args, audit_fn, handover_fn):
    action = args.action or "checklist"
    project = getattr(args, "project", None)
    test = self_check()
    rows, marks = capture(layout, project, audit_fn, handover_fn, test)
    if action == "checklist":
        rows.extend([row("P04", "NA", "仅检查，无写入计划。", "按用户目标选择预览命令。"),
                     row("P05", "NA", "只读模式。", "保持当前配置。")])
        if not args.batch:
            return report(rows + skip_post(), "inspect")
        try:
            status, before, record = previous(layout, args.batch)
            post, items = checks_after(layout, args.batch, before, marks, status, later=True)
        except EXCEPT:
            post = [row(k,"NA","未取得有效批次数据。","先核对 V05。") for k in ("V01","V02","V03","V04")]
            record = row("V05","BLOCK","批次号、清单或验收记录无效。","运行 batches 查看原用户环境中的批次，切勿修改清单。")
            return report(rows + post + [record], "recheck")
        return report(rows + post + [record], "recheck", args.batch, {"items": items})

    def invoke(token):
        if action == "clean":
            return ops.clean(layout, args.scope, token, args.profile, args.only)
        if action == "retain":
            return ops.retain(layout, args.days, token)
        if action == "optimize":
            return ops.optimize(layout, args.area, args.keep_provider, token)
        if action == "restore":
            return ops.restore(layout, args.batch, token)
        raise Stop("未知操作。")

    details = None
    code = None
    try:
        plan = invoke(None)
        if action == "restore":
            _, original, _ = previous(layout, args.batch)
            if original and original.get("project") and original["project_root"] != marks["project_root"]:
                raise Stop("恢复时必须用 --project 指定原项目，不可漏传或换目录。")
        details = describe(action, plan)
        rows.append(target_row(action, plan, args))
        validate(rows, ORDER[:ORDER.index("P05")])
        code = ops.fingerprint([SCHEMA, action, plan, marks, rows])[:16]
    except EXCEPT as error:
        if len(rows) != ORDER.index("P04"):
            raise
        rows.append(row("P04", "BLOCK", str(error) if isinstance(error,Stop) else "操作计划无法读取。",
                        "保留现状，检查目标、设置格式和权限，不扩大范围。"))
    if any(r["status"] == "BLOCK" for r in rows):
        rows.append(row("P05", "NA", "前置检查被阻断。", "解决阻断项后重新预览。"))
        return report(rows + skip_post(), "preview", details=details)
    if args.approve is None:
        rows.append(row("P05", "NA", "尚未执行。", "仅在用户已明确授权同一范围时使用预览码。"))
        return report(rows + skip_post(), "preview", details=details, approval=code)
    if not code or args.approve != code:
        rows.append(row("P05", "BLOCK", "预览码错误或检查结果、范围、文件已变化。", "重新预览并比对范围。"))
        return report(rows + skip_post(), "preview", details=details)
    rows.append(row("P05", "PASS", "本次参数和基线与预览一致。", "预览码只校验内容，授权须由执行者核实。"))
    validate(rows, ORDER[:ORDER.index("V01")])
    done = invoke(plan["approval"])
    batch = done["batch"]
    expected = {"clean": "quarantined", "optimize": "configured", "retain": "configured",
                "restore": "restored"}[action]
    with ops.recoverable(layout.vault / batch):
        after, new_marks = capture(layout, project, audit_fn, handover_fn, test)
        after.extend(rows[-2:])
        post, items = checks_after(layout, batch, marks, new_marks, expected)
        receipt = row("V05", "PASS", "本次前后逐项记录已保存并复读。", "保留批次号供下次复查。")
        result = report(after + post + [receipt], "applied", batch, {"plan": details, "items": items})
        store_receipt(layout, batch, expected, marks, rows, result)
        return result


def render(result):
    validate(result["checks"])
    phases = {"inspect":"只读检查", "preview":"预览，未写入", "applied":"已写入并复核", "recheck":"批次复查"}
    lines = [f"{phases[result['phase']]}  {result['decision']}  共 {len(ORDER)} 项  " + "  ".join(
        f"{LABEL[k]} {n}" for k,n in result["counts"].items())]
    for item in result["checks"]:
        lines.append(f"{item['id']} [{LABEL[item['status']]}] {item['name']}  {item['evidence']}  {item['next']}")
    for key, title in (("scope","范围和结果"), ("batch","批次")):
        if result.get(key) is not None:
            value = result[key]
            lines.append(title + "  " + (json.dumps(value,ensure_ascii=False) if isinstance(value,dict) else value))
    if result["review"]:
        lines.append("待核实  " + "、".join(result["review"]))
    lines.append(result["next"])
    return "\n".join(lines)
