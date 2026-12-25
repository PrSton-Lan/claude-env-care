"""Claude environment care. Run with Python 3.9+ and -I -B."""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from inventory import GROUPS, Stop, host_layout, legacy_network, process_state, protected_summary, safe
from maintenance import batches, cache_plan, verify
from optimize import AREAS, CLOUD
from gateway_audit import scan_gateway
from work_guard import project_snapshot, snapshot
from settings_audit import scan


def audit(layout, project):
    if project is not None and (not project.is_absolute() or not safe(project).is_dir()):
        raise Stop("请使用现有项目根目录的绝对路径。")
    if layout.cli is None:
        config = {"sources": {}, "findings": ["配置目录异常，未读取设置来源。"]}
    else:
        config = scan(layout.home, layout.cli, project, layout.platform)
    cache = cache_plan(layout, GROUPS)
    return {
        "mode": "read-only", "platform": layout.platform,
        "process_check": process_state(layout.platform),
        "warnings": layout.warnings, "settings": config,
        "gateway": scan_gateway(layout),
        "network_observations": legacy_network(layout),
        "protected": protected_summary(layout),
        "cache_bytes": cache["bytes"], "cache_files": {
            k: v["files"] for k, v in cache["items"].items()},
        **({"windows_paths": cache["windows_paths"]} if "windows_paths" in cache else {}),
        "skipped": cache["skipped"],
    }


def handover(layout):
    from handover import report
    from privacy import review
    result = report(layout)
    result["privacy"] = review(layout)
    return result


def run():
    parser = argparse.ArgumentParser(description="Claude 本地环境检查、缓存隔离与恢复")
    parser.add_argument("--version", action="version", version="claude-env-care 3.0.1")
    sub = parser.add_subparsers(dest="action")
    guide = sub.add_parser("checklist", help="逐项检查并给出证据、结论和下一步")
    guide.add_argument("--batch", help="复核此前的维护批次")
    audit_cmd = sub.add_parser("audit", help="只读检查，默认操作")
    audit_cmd.add_argument("--project", type=Path, help="明确指定项目根目录")
    sub.add_parser("handover", help="只读检查交接准备情况、归档和工作目录")
    snap = sub.add_parser("snapshot", help="只读计算工作数据或指定项目的摘要")
    snap.add_argument("--project", type=Path, help="仅计算明示的单个本地项目")
    snap.add_argument("--expect", help="对照此前生成的项目 SHA-256")
    clear = sub.add_parser("clean", help="隔离可重建缓存，默认只预览")
    clear.add_argument("--scope", choices=GROUPS, action="append", required=True)
    clear.add_argument("--profile", help="只隔离 audit 中指定的一个工作区")
    clear.add_argument("--only", action="append", help="仅选择该工作区内的白名单缓存项，可重复")
    tune = sub.add_parser("optimize", help="只撤销选定的用户级环境覆盖，默认只预览")
    tune.add_argument("--area", choices=tuple(AREAS), action="append", default=[])
    tune.add_argument("--keep-provider", choices=tuple(CLOUD), help="多个云开关冲突时保留指定的一项")
    keep = sub.add_parser("retain", help="延长用户级 CLI 历史保留天数，默认只预览")
    keep.add_argument("--days", type=int, required=True)
    sub.add_parser("batches", help="只读列出本机维护批次")
    check = sub.add_parser("verify", help="读取并核验指定批次")
    check.add_argument("--work", action="store_true", help="同时对照操作前的工作数据摘要")
    undo = sub.add_parser("restore", help="恢复原件或用户设置，默认只预览")
    for cmd in (guide, clear, keep, undo, tune):
        cmd.allow_abbrev = False
        cmd.add_argument("--text", action="store_true", help="按编号显示中文清单")
        cmd.add_argument("--project", type=Path, help="同时核验明确指定的单个项目根目录")
    for cmd in (clear, keep, undo, tune):
        cmd.add_argument("--approve", help="由对应预览生成的 16 位操作码")
    for cmd in (check, undo):
        cmd.add_argument("--batch", required=True, help="本机批次号")
    args = parser.parse_args()
    layout = host_layout()
    if args.action in (None, "audit"):
        return audit(layout, getattr(args, "project", None))
    if args.action in ("checklist", "clean", "optimize", "retain", "restore"):
        from checklist import execute, render
        result = execute(layout, args, audit, handover)
        if args.text:
            print(render(result))
            sys.exit(2 if result["blocked"] else 0)
        return result
    if args.action == "handover":
        return handover(layout)
    if args.action == "snapshot":
        if args.project is not None:
            return {"mode": "read-only", "project": project_snapshot(layout, args.project, args.expect)}
        if args.expect is not None:
            raise Stop("项目摘要核对需要 --project。")
        return {"mode": "read-only", "work": snapshot(layout)}
    if args.action == "batches":
        return batches(layout)
    return verify(layout, args.batch, args.work)


if __name__ == "__main__":
    if sys.version_info < (3, 9):
        sys.exit("需要 Python 3.9 或更高版本。")
    if os.name != "nt":
        os.umask(0o077)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        output = run()
        print(json.dumps(output, ensure_ascii=False, indent=2))
        if output.get("blocked"):
            sys.exit(2)
    except (OSError, ValueError, LookupError, TypeError, AttributeError, RuntimeError, ImportError, Stop) as error:
        message = str(error) if isinstance(error, Stop) else "请核对文件权限、路径、清单和 JSON 格式。"
        print(json.dumps({"status": "stopped", "type": type(error).__name__, "message": message},
                         ensure_ascii=False))
        sys.exit(2)
