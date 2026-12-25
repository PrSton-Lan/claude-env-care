"""Offline gateway indicators. Report field names, categories and counts only."""
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import sys
from xml.parsers.expat import ExpatError

from inventory import EXTRA_ROOTS
from settings_audit import (CREDENTIALS, GATEWAYS, MAX_BYTES, PROVIDERS, PROXIES,
                            _check_path, _endpoint, _load, _unique)


# Explicit output vocabulary. Never copy an arbitrary key, file name or error.
_FIELDS = (
    "deploymentMode", "disableDeploymentModeChooser", "bootstrapUrl", "bootstrapEnabled",
    "inferenceProvider", "inferenceCredentialKind", "inferenceCredentialHelper",
    "inferenceCredentialHelperWindows", "inferenceCredentialHelperArgs", "inferenceCustomHeaders",
    "inferenceGatewayBaseUrl", "inferenceGatewayApiKey", "inferenceGatewayAuthScheme",
    "inferenceGatewayOidc", "inferenceGatewayOidcAuthFlow", "inferenceIdpOidc",
    "inferenceAnthropicApiKey", "inferenceBedrockBaseUrl", "inferenceVertexBaseUrl",
    "inferenceFoundryBaseUrl", "inferenceModels", "modelDiscoveryEnabled",
    "egressProxyUrl", "egressProxyPacUrl", "forceLoginGatewayUrl", "apiKeyHelper",
)
_ENV = {
    "gateway": GATEWAYS, "provider": PROVIDERS + ("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",),
    "credential": CREDENTIALS, "proxy": PROXIES + ("NO_PROXY",),
    "tls": ("NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED"),
    "model": ("ANTHROPIC_MODEL",),
}
_ROOTS = tuple(prefix + "-" + group
               for prefix in ("mac", "local", "roaming", "msix-local", "msix-roaming")
               for group in ("desktop", "gateway")) + ("windows-data",) + EXTRA_ROOTS
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_DOMAINS = ("claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_ERRORS = (OSError, ValueError, OverflowError, RecursionError, plistlib.InvalidFileException,
           ExpatError, TypeError, LookupError)


def _inspect(reader, *args):
    try:
        return {"status": "ok", **reader(*args)}
    except FileNotFoundError:
        return {"status": "absent"}
    except _ERRORS:
        return {"status": "unknown"}


def _raw(path):
    info = _check_path(path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_BYTES:
        raise ValueError
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError
    return data


def _env_categories(env):
    if not isinstance(env, dict):
        raise ValueError
    return [category for category, names in _ENV.items() if any(env.get(name) for name in names)]


def _indicators(config):
    if not isinstance(config, dict):
        raise ValueError
    result = {"fields": [key for key in _FIELDS if key in config]}
    extra = sum(1 for key in config if isinstance(key, str) and
                key.casefold().startswith("inference") and key not in _FIELDS)
    if extra:
        result["other_inference_fields"] = extra
    if "deploymentMode" in config:
        mode = config["deploymentMode"]
        result["deployment"] = ("第三方" if mode == "3p" else "官方账号" if mode == "1p"
                                else "可选择" if mode == "any" else "未知")
    if "disableDeploymentModeChooser" in config:
        flag = config["disableDeploymentModeChooser"]
        result["mode_chooser"] = ("禁用" if flag in (True, "true", "1") else
                                  "未禁用" if flag in (False, "false", "0") else "未知")
    if "inferenceProvider" in config:
        provider = config["inferenceProvider"]
        result["provider"] = ("网关" if provider == "gateway" else "直接 API" if provider == "anthropic"
                              else "云平台" if provider in ("bedrock", "mantle", "vertex", "foundry",
                                                      "anthropicAws", "anthropicGoogleCloud") else "未知")
    if "inferenceGatewayBaseUrl" in config:
        url = config["inferenceGatewayBaseUrl"]
        result["gateway_endpoint"] = _endpoint(url) if isinstance(url, str) else "格式待核实"
    if isinstance(config.get("inferenceModels"), list):
        result["model_count"] = len(config["inferenceModels"])
    if "env" in config:
        result["environment"] = _env_categories(config["env"])
    return result


def _desktop_file(path):
    config = _load(path)
    result = _indicators(config)
    # Preferences are separate from MCP server settings, which are out of scope.
    if isinstance(config.get("preferences"), dict):
        preferences = _indicators(config["preferences"])
        if preferences != {"fields": []}:
            result["preferences"] = preferences
    return result


def _library(folder):
    """Read UUID profiles or entries listed by _meta. Metadata never supplies a path."""
    if not stat.S_ISDIR(_check_path(folder).st_mode):
        raise ValueError
    meta = {}
    try:
        meta = _load(folder / "_meta.json")
        state = "ok"
    except FileNotFoundError:
        state = "absent"
    except _ERRORS:
        state = "unknown"
    current = meta.get("appliedId")
    entries = meta.get("entries", [])
    if not isinstance(entries, list) or (current is not None and not isinstance(current, str)):
        state, entries, current = "unknown", [], None
    known = {row["id"] for row in entries if isinstance(row, dict) and isinstance(row.get("id"), str)}
    if current:
        known.add(current)
    result = {"metadata": state, "saved": 0, "unreadable": 0, "gateway_profiles": 0,
              "selected": {"status": "unresolved" if current else "unset" if state == "ok" else "unknown"}}
    fields = set()
    with os.scandir(folder) as files:
        for index, item in enumerate(files):
            if index >= 1024 or result["saved"] >= 100:
                result["status"] = "partial"
                break
            path = Path(item.path)
            if path.name == "_meta.json" or path.suffix != ".json":
                continue
            if not (_UUID.fullmatch(path.stem) or
                    (path.stem in known and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", path.stem))):
                continue
            if path.is_reserved():
                continue
            report = _inspect(_desktop_file, path)
            result["saved"] += 1
            if path.stem == current:
                result["selected"] = report
            if report["status"] != "ok":
                result["unreadable"] += 1
                continue
            fields.update(report["fields"])
            if report.get("provider") == "网关" or "gateway_endpoint" in report:
                result["gateway_profiles"] += 1
            if "other_inference_fields" in report:
                result["other_inference_fields"] = (result.get("other_inference_fields", 0)
                                                    + report["other_inference_fields"])
    result["fields"] = sorted(fields)
    return result


def _profile(root):
    if not stat.S_ISDIR(_check_path(root).st_mode):
        raise ValueError
    return {"config.json": _inspect(_desktop_file, root / "config.json"),
            "claude_desktop_config.json": _inspect(_desktop_file, root / "claude_desktop_config.json"),
            "configLibrary": _inspect(_library, root / "configLibrary")}


def _cli(path):
    return {"primaryApiKey": "present" if "primaryApiKey" in _load(path) else "absent"}


def _hosts(path):
    count = 0
    raw = _raw(path)
    text = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    for line in text.splitlines():
        parts = line.partition("#")[0].split()
        if len(parts) < 2:
            continue
        try:
            ipaddress.ip_address(parts[0])
        except ValueError:
            continue
        for alias in parts[1:]:
            name = alias.lower().removesuffix(".")
            if (len(name) <= 253 and any(name == d or name.endswith("." + d) for d in _DOMAINS)
                    and all(_LABEL.fullmatch(label) for label in name.split("."))):
                count += 1
    return {"matching_aliases": count}


def _plist(path):
    return _indicators(plistlib.loads(_raw(path)))


def _mac_policy(root, user):
    result = {}
    for scope, directory in (("machine", root), ("user", root / user)):
        for label, domain in (("desktop", "claudefordesktop"), ("code", "claudecode")):
            result[scope + "_" + label] = _inspect(_plist, directory / ("com.anthropic." + domain + ".plist"))
    return result


def _registry(reg, hive, kind):
    path = {"desktop": r"SOFTWARE\Policies\Claude", "code": r"SOFTWARE\Policies\ClaudeCode",
            "anthropic": r"SOFTWARE\Policies\Anthropic",
            "environment": r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"}[kind]
    with reg.OpenKey(hive, path, 0, reg.KEY_READ | reg.KEY_WOW64_64KEY) as key:
        if kind == "environment":
            found = {}
            for names in _ENV.values():
                for name in names:
                    if name.islower():
                        continue
                    try:
                        found[name] = reg.QueryValueEx(key, name)[0]
                    except FileNotFoundError:
                        pass
            return {"categories": _env_categories(found)}
        if kind == "code":
            value, value_type = reg.QueryValueEx(key, "Settings")
            if value_type not in (reg.REG_SZ, reg.REG_EXPAND_SZ) or len(value) > MAX_BYTES:
                raise ValueError
            return _indicators(json.loads(value, object_pairs_hook=_unique))
        count = reg.QueryInfoKey(key)[1]
        if count > 1024:
            raise ValueError
        config = {}
        for index in range(count):
            name, value, value_type = reg.EnumValue(key, index)
            if value_type in (reg.REG_SZ, reg.REG_EXPAND_SZ, reg.REG_DWORD):
                if name in _FIELDS or name.casefold().startswith("inference"):
                    config[name] = value
        return {"direct_values": count, **_indicators(config)}


def _windows_policy(reg):
    report = {}
    for scope, hive in (("HKLM", reg.HKEY_LOCAL_MACHINE), ("HKCU", reg.HKEY_CURRENT_USER)):
        for kind in ("desktop", "code", "anthropic"):
            report[scope + "_" + kind] = _inspect(_registry, reg, hive, kind)
    report["machine_environment"] = _inspect(_registry, reg, reg.HKEY_LOCAL_MACHINE, "environment")
    return report


def scan_gateway(layout):
    """Inspect configured sources without inferring which provider handled a request."""
    profiles = {}
    for label in _ROOTS:
        if label in layout.roots:
            profile = _inspect(_profile, layout.roots[label][1])
            if profile["status"] != "absent":
                profiles[label] = profile
    report = {"profiles": profiles, "cli": _inspect(_cli, layout.home / ".claude.json"),
              "policy": {"status": "unknown"}, "hosts": {"status": "unknown"}}
    native = {"macos": "darwin", "windows": "win32"}.get(layout.platform)
    if native != sys.platform or layout.home != Path.home():
        return report
    if native == "darwin":
        report["hosts"] = _inspect(_hosts, Path("/private/etc/hosts"))
        try:
            import pwd
            user = pwd.getpwuid(os.getuid()).pw_name
            if user and Path(user).name == user and user != "..":
                report["policy"] = _mac_policy(Path("/Library/Managed Preferences"), user)
        except (ImportError, OSError, KeyError):
            pass
    else:
        if os.environ.get("SystemRoot"):
            report["hosts"] = _inspect(_hosts, Path(os.environ["SystemRoot"]) / "System32/drivers/etc/hosts")
        try:
            import winreg
            report["policy"] = _windows_policy(winreg)
        except ImportError:
            pass
    return report
