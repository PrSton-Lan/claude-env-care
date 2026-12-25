"""Presence-only handover indicators. Never open cookie stores, keychains or credential files."""
from handover import _probe, _read, _select, _ERRORS


def flags(home, path, keys):
    try:
        data = _select(_read(home, path), dict.fromkeys(keys, "nonempty"))
        return {"status": "ok", "present": [key for key in keys if data.get(key)]}
    except FileNotFoundError:
        return {"status": "absent"}
    except _ERRORS:
        return {"status": "unknown"}


def review(layout):
    home = layout.home
    user = flags(home, home / ".claude.json", ("oauthAccount", "primaryApiKey", "customApiKeyResponses"))
    result = {"cli_state": user, "desktop": {},
              "keychain": "not-inspected", "remote_sessions": "not-inspected",
              "browser_signin": "not-inspected", "login_status": "not-inferred"}
    if layout.cli:
        result["cli_credential_file"] = _probe(home, layout.cli / ".credentials.json", False)
        result["backup_directory"] = _probe(home, layout.cli / "backups")
        if layout.cli != home:
            result["alternate_cli_state"] = flags(home, layout.cli / ".claude.json",
                                                 ("oauthAccount", "primaryApiKey", "customApiKeyResponses"))
    else:
        result["cli_credential_file"] = "unknown"
    for name, (kind, root) in layout.roots.items():
        if kind == "cli" or _probe(home, root) == "absent":
            continue
        result["desktop"][name] = {
            "account_fields": flags(home, root / "config.json",
                                    ("lastKnownAccountUuid", "lastActiveOrgUuid", "lastActiveOrgId")),
            "cookie_store": [_probe(home, root / p, False) for p in ("Cookies", "Network/Cookies")],
            "local_storage": _probe(home, root / "Local Storage"),
            "indexed_db": _probe(home, root / "IndexedDB"),
        }
    result["existing_handover_backup"] = _probe(home, home / ".claude-handover-backup")
    return result
