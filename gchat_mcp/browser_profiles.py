"""Cross-platform Chromium profile discovery (`Local State`), shared account→profile mapping,
and `--profile-directory` multi-profile browser launcher for the Roshi / TWiN MCP ecosystem.

Stores shared user preferences in the canonical OS-native TWiN/Roshi-MCP shared directory
(`%LOCALAPPDATA%\\TWiN\\Roshi-MCP\\shared\\auth_preferences.json` on Windows,
`~/Library/Application Support/TWiN/Roshi-MCP/shared/auth_preferences.json` on macOS,
`${XDG_DATA_HOME:-~/.local/share}/TWiN/Roshi-MCP/shared/auth_preferences.json` on Linux).

SECURITY: Reads only safe profile display metadata (`name`, `user_name`, `gaia_name`, directory name)
from Chromium's `Local State` JSON — never reads or exposes cookies, tokens, passwords, or `ws_url`.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

BROWSER_PRIORITY: tuple[str, ...] = ("chrome", "brave", "msedge", "vivaldi", "opera", "chromium")

_BROWSER_META: dict[str, dict[str, Any]] = {
    "chrome": {
        "name": "Google Chrome",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "win_paths": (
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
        ),
        "win_user_data": r"%LOCALAPPDATA%\Google\Chrome\User Data",
        "mac_app": "Google Chrome",
        "mac_bin": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "mac_user_data": "~/Library/Application Support/Google/Chrome",
        "linux_cmds": ("google-chrome", "google-chrome-stable", "chrome"),
        "linux_user_data": "~/.config/google-chrome",
    },
    "brave": {
        "name": "Brave Browser",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "win_paths": (
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe",
        ),
        "win_user_data": r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data",
        "mac_app": "Brave Browser",
        "mac_bin": "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "mac_user_data": "~/Library/Application Support/BraveSoftware/Brave-Browser",
        "linux_cmds": ("brave-browser", "brave"),
        "linux_user_data": "~/.config/BraveSoftware/Brave-Browser",
    },
    "msedge": {
        "name": "Microsoft Edge",
        "inspect_url": "edge://inspect/#remote-debugging",
        "win_paths": (
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe",
        ),
        "win_user_data": r"%LOCALAPPDATA%\Microsoft\Edge\User Data",
        "mac_app": "Microsoft Edge",
        "mac_bin": "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "mac_user_data": "~/Library/Application Support/Microsoft Edge",
        "linux_cmds": ("microsoft-edge", "microsoft-edge-stable", "msedge"),
        "linux_user_data": "~/.config/microsoft-edge",
    },
    "vivaldi": {
        "name": "Vivaldi",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "win_paths": (
            r"%LOCALAPPDATA%\Vivaldi\Application\vivaldi.exe",
            r"C:\Program Files\Vivaldi\Application\vivaldi.exe",
        ),
        "win_user_data": r"%LOCALAPPDATA%\Vivaldi\User Data",
        "mac_app": "Vivaldi",
        "mac_bin": "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
        "mac_user_data": "~/Library/Application Support/Vivaldi",
        "linux_cmds": ("vivaldi", "vivaldi-stable"),
        "linux_user_data": "~/.config/vivaldi",
    },
    "opera": {
        "name": "Opera",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "win_paths": (
            r"%LOCALAPPDATA%\Programs\Opera\opera.exe",
            r"%LOCALAPPDATA%\Programs\Opera GX\opera.exe",
        ),
        "win_user_data": r"%APPDATA%\Opera Software\Opera Stable",
        "mac_app": "Opera",
        "mac_bin": "/Applications/Opera.app/Contents/MacOS/Opera",
        "mac_user_data": "~/Library/Application Support/com.operasoftware.Opera",
        "linux_cmds": ("opera",),
        "linux_user_data": "~/.config/opera",
    },
    "chromium": {
        "name": "Chromium",
        "inspect_url": "chrome://inspect/#remote-debugging",
        "win_paths": (r"%LOCALAPPDATA%\Chromium\Application\chrome.exe",),
        "win_user_data": r"%LOCALAPPDATA%\Chromium\User Data",
        "mac_app": "Chromium",
        "mac_bin": "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "mac_user_data": "~/Library/Application Support/Chromium",
        "linux_cmds": ("chromium", "chromium-browser"),
        "linux_user_data": "~/.config/chromium",
    },
}


def _expand(p: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(p)))


def get_twin_roshi_shared_dir() -> Path:
    """Return canonical OS-native shared TWiN/Roshi-MCP directory (honors TWIN_ROSHI_HOME)."""
    override = os.environ.get("TWIN_ROSHI_HOME", "").strip()
    if override:
        base = Path(os.path.expanduser(override))
    elif sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        base = Path(local_app) / "TWiN" / "Roshi-MCP"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / "TWiN" / "Roshi-MCP"
    else:
        xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        base = Path(xdg) / "TWiN" / "Roshi-MCP"
    shared = base / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    return shared


def get_shared_auth_prefs_path() -> Path:
    return get_twin_roshi_shared_dir() / "auth_preferences.json"


def load_shared_auth_preferences() -> dict[str, Any]:
    p = get_shared_auth_prefs_path()
    if p.is_file():
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except Exception:
            pass
    return {"preferred_browser": "chrome", "account_profiles": {}}


def save_shared_auth_preferences(prefs: dict[str, Any]) -> Path:
    from .config_store import atomic_write_json

    p = get_shared_auth_prefs_path()
    atomic_write_json(p, prefs, indent=2, ensure_ascii=False, mode=0o600)
    return p


def get_browser_user_data_dir(browser_id: str = "chrome") -> Path | None:
    meta = _BROWSER_META.get((browser_id or "chrome").strip().lower())
    if not meta:
        return None
    if sys.platform == "win32":
        raw = meta.get("win_user_data")
    elif sys.platform == "darwin":
        raw = meta.get("mac_user_data")
    else:
        raw = meta.get("linux_user_data")
    return _expand(raw) if raw else None


def find_browser_executable(browser_id: str = "chrome") -> str | None:
    bid = (browser_id or "chrome").strip().lower()
    meta = _BROWSER_META.get(bid)
    if not meta:
        return None
    if sys.platform == "win32":
        for raw in meta.get("win_paths", ()):
            cand = _expand(raw)
            if cand.is_file():
                return str(cand)
        return shutil.which(bid)
    if sys.platform == "darwin":
        mac_bin = Path(str(meta.get("mac_bin") or ""))
        if mac_bin.is_file():
            return str(mac_bin)
        return shutil.which(bid)
    for cmd in meta.get("linux_cmds", ()):
        found = shutil.which(cmd)
        if found:
            return found
    return None


def discover_browser_profiles(
    browser_id: str = "chrome",
    *,
    user_data_dir: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Read Chromium's `Local State` JSON to list available `--profile-directory` profiles safely.

    Returns safe metadata only (`profile_directory`, `display_name`, `email`, `gaia_name`, `is_last_used`).
    """
    bid = (browser_id or "chrome").strip().lower()
    udir = Path(user_data_dir) if user_data_dir is not None else get_browser_user_data_dir(bid)
    if not udir:
        return []
    local_state = udir / "Local State"
    if not local_state.is_file():
        return []
    try:
        data = json.loads(local_state.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return []

    prof_block = data.get("profile") if isinstance(data, dict) else None
    if not isinstance(prof_block, dict):
        return []
    info_cache = prof_block.get("info_cache")
    if not isinstance(info_cache, dict):
        return []

    last_used = str(prof_block.get("last_used") or "")
    last_active = set(str(x) for x in (prof_block.get("last_active_profiles") or []))

    profiles: list[dict[str, Any]] = []
    for pdir, meta in info_cache.items():
        if not isinstance(meta, dict):
            continue
        pdir_str = str(pdir).strip()
        if not pdir_str or pdir_str.lower() in ("guest profile", "system profile"):
            continue
        email = str(meta.get("user_name") or "").strip()
        disp = str(meta.get("name") or "").strip()
        gaia = str(meta.get("gaia_name") or "").strip()
        profiles.append(
            {
                "browser": bid,
                "profile_directory": pdir_str,
                "display_name": disp or gaia or pdir_str,
                "email": email,
                "gaia_name": gaia,
                "is_last_used": pdir_str == last_used,
                "is_active": pdir_str in last_active,
            }
        )

    # Sort Default first, then Profile N naturally, then alphabetical
    def _sort_key(item: dict[str, Any]) -> tuple[int, int, str]:
        d = item["profile_directory"]
        if d == "Default":
            return (0, 0, d)
        if d.lower().startswith("profile "):
            tail = d.split(" ", 1)[1].strip()
            if tail.isdigit():
                return (1, int(tail), d)
        return (2, 0, d.lower())

    profiles.sort(key=_sort_key)
    return profiles


def _normalize_hint(val: str | None) -> str:
    return (val or "").strip().lower()


def save_account_profile_mapping(
    account_key: str,
    profile_directory: str,
    *,
    browser_id: str = "chrome",
    mcp_id: str = "",
) -> dict[str, Any]:
    """Persist a mapping from an account email/alias (or `<mcp_id>:<account>`) to a Chromium `--profile-directory`."""
    key = _normalize_hint(account_key)
    pdir = (profile_directory or "").strip()
    if not key:
        raise ValueError("account_key is required")
    if not pdir:
        raise ValueError("profile_directory is required")
    bid = (browser_id or "chrome").strip().lower()

    prefs = load_shared_auth_preferences()
    mappings = dict(prefs.get("account_profiles") or {})
    full_key = f"{_normalize_hint(mcp_id)}:{key}" if _normalize_hint(mcp_id) else key
    entry = {"browser": bid, "profile_directory": pdir}
    mappings[full_key] = entry
    # Also store general email/account key when no general mapping exists yet so sibling MCPs benefit automatically
    if _normalize_hint(mcp_id) and key not in mappings:
        mappings[key] = entry
    prefs["account_profiles"] = mappings
    path = save_shared_auth_preferences(prefs)
    return {"status": "saved", "key": full_key, "mapping": entry, "prefs_path": str(path)}


def remove_account_profile_mapping(account_key: str, *, mcp_id: str = "") -> dict[str, Any]:
    key = _normalize_hint(account_key)
    full_key = f"{_normalize_hint(mcp_id)}:{key}" if _normalize_hint(mcp_id) else key
    prefs = load_shared_auth_preferences()
    mappings = dict(prefs.get("account_profiles") or {})
    removed = mappings.pop(full_key, None)
    prefs["account_profiles"] = mappings
    save_shared_auth_preferences(prefs)
    return {"status": "removed" if removed else "not_found", "key": full_key}


def resolve_profile_for_account(
    account_hint: str | None = None,
    *,
    profile_directory: str | None = None,
    browser_id: str = "chrome",
    mcp_id: str = "",
    user_data_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Resolve the best Chromium `--profile-directory` for an account email/alias/profile hint.

    Resolution order:
      1. Explicit `profile_directory` argument (matches directory name or display name/email if passed).
      2. Saved shared mapping in `<TWiN/Roshi-MCP>/shared/auth_preferences.json` (`<mcp>:<hint>`, then `<hint>`).
      3. Exact case-insensitive email match in Chromium `Local State` (`user_name`).
      4. Direct profile directory name or display/gaia name match in `Local State`.
      5. Email local-part / domain match if unambiguous (single match).
    """
    bid = (browser_id or "chrome").strip().lower()
    profiles = discover_browser_profiles(bid, user_data_dir=user_data_dir)
    by_dir = {p["profile_directory"].lower(): p for p in profiles}

    # 1. Explicit profile_directory
    if profile_directory and profile_directory.strip():
        raw_p = profile_directory.strip()
        matched = by_dir.get(raw_p.lower())
        return {
            "resolved": True,
            "source": "explicit",
            "browser": bid,
            "profile_directory": matched["profile_directory"] if matched else raw_p,
            "profile": matched,
        }

    hint = _normalize_hint(account_hint)
    mcp_norm = _normalize_hint(mcp_id)
    prefs = load_shared_auth_preferences()
    mappings = prefs.get("account_profiles") or {}

    # 2. Saved mapping (MCP-scoped first, then global account key, then MCP default)
    if isinstance(mappings, dict):
        lookup_keys = []
        if mcp_norm and hint:
            lookup_keys.append(f"{mcp_norm}:{hint}")
        if hint:
            lookup_keys.append(hint)
        if mcp_norm:
            lookup_keys.append(f"{mcp_norm}:default")
        for lk in lookup_keys:
            entry = mappings.get(lk)
            if isinstance(entry, dict) and entry.get("profile_directory"):
                pdir = str(entry["profile_directory"]).strip()
                eb = str(entry.get("browser") or bid).strip().lower()
                matched = by_dir.get(pdir.lower()) if eb == bid else None
                return {
                    "resolved": True,
                    "source": f"saved_mapping:{lk}",
                    "browser": eb,
                    "profile_directory": matched["profile_directory"] if matched else pdir,
                    "profile": matched,
                }
            if isinstance(entry, str) and entry.strip():
                pdir = entry.strip()
                matched = by_dir.get(pdir.lower())
                return {
                    "resolved": True,
                    "source": f"saved_mapping:{lk}",
                    "browser": bid,
                    "profile_directory": matched["profile_directory"] if matched else pdir,
                    "profile": matched,
                }

    if not hint:
        return {"resolved": False, "source": "none", "browser": bid, "profile_directory": None, "profile": None}

    # 3. Exact email match in Local State
    for p in profiles:
        if _normalize_hint(p.get("email")) == hint:
            return {
                "resolved": True,
                "source": "local_state_email",
                "browser": bid,
                "profile_directory": p["profile_directory"],
                "profile": p,
            }

    # 4. Exact directory name, display name, or gaia_name match
    for p in profiles:
        if hint in (
            _normalize_hint(p.get("profile_directory")),
            _normalize_hint(p.get("display_name")),
            _normalize_hint(p.get("gaia_name")),
        ):
            return {
                "resolved": True,
                "source": "local_state_name",
                "browser": bid,
                "profile_directory": p["profile_directory"],
                "profile": p,
            }

    # 5. Unambiguous email local-part or domain match (e.g. "work" matching display_name or domain)
    partial_hits = [
        p
        for p in profiles
        if (
            (p.get("email") and (hint == _normalize_hint(p["email"]).split("@", 1)[0] or hint == _normalize_hint(p["email"]).split("@", 1)[-1]))
            or (p.get("display_name") and hint in _normalize_hint(p["display_name"]))
        )
    ]
    if len(partial_hits) == 1:
        p = partial_hits[0]
        return {
            "resolved": True,
            "source": "local_state_unique_match",
            "browser": bid,
            "profile_directory": p["profile_directory"],
            "profile": p,
        }

    return {"resolved": False, "source": "unmatched", "browser": bid, "profile_directory": None, "profile": None}


def is_isolated_windows_desktop() -> bool:
    """Return True if running on a non-Default Windows desktop (e.g. WinSta0\\exebox-*)."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        u = ctypes.windll.user32
        k = ctypes.windll.kernel32
        hdesk = u.GetThreadDesktop(k.GetCurrentThreadId())
        buf = ctypes.create_unicode_buffer(256)
        needed = wintypes.DWORD()
        if u.GetUserObjectInformationW(hdesk, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
            return (buf.value or "Default").strip().lower() != "default"
    except Exception:
        pass
    return False


def try_delegate_open_via_server_manager(
    url: str,
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
    mcp_id: str = "",
    new_window: bool = False,
    port: int = 8790,
    timeout: float = 3.0,
) -> dict[str, Any] | None:
    """Delegate browser launch to Roshi Server Manager's Default-desktop daemon over loopback."""
    import urllib.request

    payload = json.dumps(
        {
            "url": url,
            "browser": browser_id,
            "profile_directory": profile_directory,
            "account_hint": account_hint,
            "mcp_id": mcp_id,
            "new_window": new_window,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{int(port)}/api/v1/browser/open",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict) and data.get("launched"):
                data["delegated_via_server_manager"] = True
                return data
    except Exception:
        pass
    return None


def launch_browser_with_profile(
    url: str,
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
    mcp_id: str = "",
    new_window: bool = False,
    allow_server_manager_delegation: bool = False,
) -> dict[str, Any]:
    """Launch or focus the user's real Chromium browser directly into the resolved `--profile-directory` and target URL.

    Works identically when the browser is completely closed OR already running (in the same or another profile),
    never opens `about:blank`, and passes zero unsupported/automation flags.
    """
    clean_url = (url or "").strip()
    if not clean_url or clean_url.lower() == "about:blank":
        raise ValueError("Target URL must be a real page URL, never about:blank.")

    if allow_server_manager_delegation and is_isolated_windows_desktop():
        delegated = try_delegate_open_via_server_manager(
            clean_url,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id=mcp_id,
            new_window=new_window,
        )
        if delegated is not None:
            return delegated

    prefs = load_shared_auth_preferences()
    bid = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
    resolved = resolve_profile_for_account(
        account_hint=account_hint,
        profile_directory=profile_directory,
        browser_id=bid,
        mcp_id=mcp_id,
    )
    bid = str(resolved.get("browser") or bid)
    target_profile = resolved.get("profile_directory")

    exe = find_browser_executable(bid)
    if not exe:
        for cand in BROWSER_PRIORITY:
            exe = find_browser_executable(cand)
            if exe:
                bid = cand
                break
    if not exe:
        return {
            "launched": False,
            "browser": bid,
            "profile_directory": target_profile,
            "url": clean_url,
            "error": "No supported Chromium browser executable found.",
        }

    cmd: list[str] = [exe]
    if target_profile:
        cmd.append(f"--profile-directory={target_profile}")
    if new_window:
        cmd.append("--new-window")
    cmd.append(clean_url)

    kwargs: dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
    else:
        kwargs["start_new_session"] = True

    subprocess.Popen(cmd, **kwargs)
    return {
        "launched": True,
        "browser": bid,
        "profile_directory": target_profile,
        "resolution_source": resolved.get("source"),
        "profile": resolved.get("profile"),
        "url": clean_url,
    }


def list_all_browser_profiles_summary(browser_id: str | None = None) -> dict[str, Any]:
    """Return discovered profiles across installed Chromium browsers + saved shared mappings (safe metadata only)."""
    prefs = load_shared_auth_preferences()
    preferred = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
    by_browser: dict[str, list[dict[str, Any]]] = {}
    targets = (preferred,) if browser_id else BROWSER_PRIORITY
    for bid in targets:
        profs = discover_browser_profiles(bid)
        if profs:
            by_browser[bid] = profs
    return {
        "preferred_browser": preferred,
        "shared_prefs_path": str(get_shared_auth_prefs_path()),
        "profiles": by_browser.get(preferred, []),
        "browsers": by_browser,
        "account_profiles": prefs.get("account_profiles") or {},
    }
