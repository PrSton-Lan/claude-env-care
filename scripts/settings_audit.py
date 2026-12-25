"""Offline diagnostics. Only non-secret retention periods are shown numerically."""
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Optional
from urllib.parse import urlsplit


GATEWAYS = ("ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL",
            "ANTHROPIC_VERTEX_BASE_URL", "ANTHROPIC_FOUNDRY_BASE_URL")
PROVIDERS = ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY")
CREDENTIALS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
CONTEXT = ("CLAUDE_CODE_MAX_CONTEXT_TOKENS", "DISABLE_COMPACT", "DISABLE_AUTO_COMPACT",
           "CLAUDE_CODE_DISABLE_UNKNOWN_MODEL_WINDOW_ENFORCEMENT", "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE",
           "CLAUDE_CODE_MAX_OUTPUT_TOKENS", "MAX_THINKING_TOKENS", "API_TIMEOUT_MS")
FIELDS = GATEWAYS + PROVIDERS + CREDENTIALS + PROXIES + CONTEXT + (
    "NO_PROXY", "no_proxy", "ANTHROPIC_MODEL", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",
    "NODE_TLS_REJECT_UNAUTHORIZED", "NODE_EXTRA_CA_CERTS",
)
MAX_BYTES = 4 * 1024 * 1024


def _check_path(path):
    if not path.is_absolute() or ".." in path.parts or path.drive.startswith("\\\\"):
        raise ValueError("unsupported path")
    for item in [*reversed(path.parents), path]:
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("linked path")
    return info


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def _load(path):
    info = _check_path(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES or info.st_nlink != 1:
        raise ValueError("unsupported file")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened):
            raise ValueError("source changed")
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("size changed")
    config = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
    if not isinstance(config, dict) or not isinstance(config.get("env", {}), dict):
        raise ValueError("invalid format")
    return config


def _system_env(platform):
    selected = {}
    if platform == "windows":
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            for name in FIELDS:
                if name.islower():
                    continue  # Windows environment names are case-insensitive.
                try:
                    selected[name] = winreg.QueryValueEx(key, name)[0]
                except FileNotFoundError:
                    pass
    else:
        for name in FIELDS:
            result = subprocess.run(
                ["/bin/launchctl", "getenv", name], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2,
            )
            if result.returncode == 0:
                selected[name] = result.stdout.decode("utf-8").rstrip("\n")
            elif result.returncode not in (1, 113):
                raise OSError("launchctl unavailable")
    return selected


def _endpoint(value):
    try:
        url = urlsplit(value)
        host = url.hostname
        _ = url.port  # Reject malformed port numbers.
        if not host or url.scheme not in ("http", "https", "socks", "socks5", "socks5h"):
            return "格式待核实"
        if host.rstrip(".") == "localhost":
            local = True
        else:
            try:
                addr = ipaddress.ip_address(host)
                local = addr.is_loopback
                if not local and addr.is_private:
                    return "内网或保留地址"
            except ValueError:
                local = False
        if local:
            return "本机"
        if host.rstrip(".") == "api.anthropic.com":
            return "Anthropic API"
        return "其他服务"
    except ValueError:
        return "格式待核实"


def _enabled(value):
    return str(value).strip().lower() in ("true", "1", "on", "yes")


def scan(home: Path, cli: Path, project: Optional[Path], platform: str) -> dict:
    """Inspect local candidates, without claiming to determine the effective provider."""
    files = [("用户", cli / "settings.json")]
    if project is not None:
        root = project / ".claude"
        if root != cli:
            files.append(("项目", root / "settings.json"))
        files.append(("项目本地", root / "settings.local.json"))
    sources = {}
    findings = []
    configs = {"当前进程": {"env": os.environ}}
    native = (platform == "macos" and sys.platform == "darwin") or (
        platform == "windows" and sys.platform == "win32")
    if native and home == Path.home():
        label = "登录环境" if platform == "macos" else "用户环境"
        try:
            configs[label] = {"env": _system_env(platform)}
        except (ImportError, OSError, subprocess.TimeoutExpired, UnicodeError):
            findings.append(f"{label}无法完整读取。")
        system = (Path("/Library/Application Support/ClaudeCode") if platform == "macos"
                  else Path(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles")
                            or r"C:\Program Files") / "ClaudeCode")
        files.append(("托管", system / "managed-settings.json"))
        parts = system / "managed-settings.d"
        try:
            if stat.S_ISDIR(_check_path(parts).st_mode):
                for index, path in enumerate(sorted(parts.glob("*.json")), 1):
                    if index > 100:
                        findings.append("托管文件超过 100 份，仅检查前 100 份。")
                        break
                    files.append((f"托管片段 {index}", path))
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            findings.append("托管片段目录无法安全读取。")
    for label, path in files:
        try:
            configs[label] = _load(path)
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError):
            findings.append(f"{label}设置读取失败，请核对 JSON、重复键、大小、权限或路径链接。")

    seen = {}
    modes = set()
    methods = set()
    for label, config in configs.items():
        env = config.get("env", {})
        fields = []
        endpoints = {}
        for name in FIELDS:
            if name not in env or (os.name == "nt" and env is os.environ and name.islower()):
                continue
            value = env[name]
            if not isinstance(value, str):
                findings.append(f"{label} 的 {name} 应为字符串。")
                continue
            if not value.strip():
                continue
            fields.append(name)
            if name in GATEWAYS + PROXIES:
                kind = _endpoint(value)
                endpoints[name] = kind
                if kind == "格式待核实":
                    findings.append(f"{label} 的 {name} 地址格式待核实。")
                elif name in GATEWAYS and value.strip().lower().startswith("http://") and not kind.startswith("本机"):
                    findings.append(f"{label} 的 {name} 使用非本机 HTTP，需核实传输保护。")
            if name in PROVIDERS and _enabled(value):
                modes.add(name)
            if name in CREDENTIALS:
                methods.add(name)
            if name in GATEWAYS + CREDENTIALS + PROXIES + PROVIDERS + ("ANTHROPIC_MODEL",):
                normalized = name.upper()
                if normalized in seen:
                    kind = "相同" if seen[normalized] == value else "不同"
                    findings.append(f"{normalized} 在多处设置，值{kind}。请核对生效来源。")
                else:
                    seen[normalized] = value
        if str(env.get("NODE_TLS_REJECT_UNAUTHORIZED", "")).strip() == "0":
            findings.append(f"{label} 禁用了 Node TLS 证书验证，请检查配置来源。")
        if _enabled(env.get("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST")):
            findings.append(f"{label} 使用宿主管理的服务商，需在宿主内核实生效模型和网关。")
        if config.get("apiKeyHelper"):
            fields.append("apiKeyHelper")
            methods.add("apiKeyHelper")
        retention = {}
        for key in ("cleanupPeriodDays", "desktopSessionCleanupPeriodDays"):
            if key not in config:
                continue
            fields.append(key)
            days = config[key]
            if type(days) is not int or days < 1:
                findings.append(f"{label} 的 {key} 格式待核实。")
            else:
                retention[key] = days
                if days < 7:
                    findings.append(f"{label} 的 {key} 低于 7 天，请先核对会话备份。")
        if _enabled(env.get("DISABLE_COMPACT")):
            findings.append(f"{label} 设置了 DISABLE_COMPACT，手动和自动压缩均可能不可用。")
        elif _enabled(env.get("DISABLE_AUTO_COMPACT")):
            findings.append(f"{label} 关闭了自动压缩，请留意剩余上下文。")
        if _enabled(env.get("CLAUDE_CODE_DISABLE_UNKNOWN_MODEL_WINDOW_ENFORCEMENT")):
            findings.append(f"{label} 对未知模型关闭了窗口保护，请核实网关模型及实际窗口。")
        for key in ("CLAUDE_AUTOCOMPACT_PCT_OVERRIDE", "CLAUDE_CODE_MAX_OUTPUT_TOKENS",
                    "MAX_THINKING_TOKENS", "API_TIMEOUT_MS"):
            if key not in fields:
                continue
            value = str(env[key])
            if not (value.isascii() and value.isdigit() and len(value) <= 12
                    and (int(value) > 0 or key == "MAX_THINKING_TOKENS")
                    and (key != "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE" or int(value) <= 100)):
                findings.append(f"{label} 的 {key} 数值格式或范围异常。")
        size = env.get("CLAUDE_CODE_MAX_CONTEXT_TOKENS")
        if size:
            if not isinstance(size, str) or not size.isascii() or not size.isdigit() or not size.lstrip("0"):
                findings.append(f"{label} 的上下文窗口设置应为正整数。")
            else:
                findings.append(f"{label} 自定义了上下文窗口，请对照模型或网关实际限制。")
        sandbox = config.get("sandbox")
        if isinstance(sandbox, dict) and sandbox.get("enabled") is False:
            findings.append(f"{label} 明确禁用了命令沙箱，请核对使用场景。")
        perms = config.get("permissions")
        if isinstance(perms, dict) and perms.get("defaultMode") == "bypassPermissions":
            findings.append(f"{label} 默认跳过权限审批，交接前请复核权限配置。")
        network = sandbox.get("network") if isinstance(sandbox, dict) else None
        if isinstance(network, dict):
            for key in ("httpProxyPort", "socksProxyPort"):
                if key in network:
                    fields.append("sandbox.network." + key)
        sources[label] = {"fields": fields, "endpoints": endpoints}
        if retention:
            sources[label]["retention_days"] = retention
    if len(modes) > 1:
        findings.append("检测到多种云服务商开关，请确认要使用的服务商和实际生效来源。")
    if len(methods) > 1:
        findings.append("检测到多种认证来源，请用 Claude Code 的 /status 核实当前认证方式。")
    if modes and "ANTHROPIC_BASE_URL" in seen:
        findings.append("云服务商开关和自定义 API 地址同时存在，请核对实际请求目标。")
    return {"sources": sources, "findings": list(dict.fromkeys(findings))}
