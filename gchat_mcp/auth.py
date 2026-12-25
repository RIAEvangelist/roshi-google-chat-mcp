"""Multi-account authentication and private Incoming Webhook registry for Roshi's Google Chat MCP.

Supports four account modes under one unified store:
1. `oauth` — Official Google Chat REST API v1 (Workspace User OAuth 2.0 loopback flow + auto-refresh)
2. `service_account` — Google Chat App / Workspace Service Account RS256 JWT (with optional subject delegation)
3. `web` — Zero-GCP Google Chat Web Session (`chat.google.com/u/{authuser}`) via persistent Chrome/Edge profile
4. `env` — Optional environment Bearer token (`GCHAT_ACCESS_TOKEN` / `GCLI_ACCESS_TOKEN` from env or `~/.env`)

SECURITY CONTRACT:
- Never return OAuth access/refresh tokens, client secrets, service-account private keys,
  browser session cookies (`SAPISID`, `SID`, `OSID`), or Incoming Webhook secret tokens in tool outputs.
- All credentials live privately in `~/.roshi-google-chat-mcp/` (mode 0600 on POSIX).
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from .crypto import active_crypto_backend, read_encrypted_json, write_encrypted_json
from .policy import DEFAULT_STATE_DIR

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
CHAT_WEB_ORIGIN = "https://chat.google.com"

DEFAULT_OAUTH_SCOPES = [
    "https://www.googleapis.com/auth/chat.spaces",
    "https://www.googleapis.com/auth/chat.messages",
    "https://www.googleapis.com/auth/chat.memberships.readonly",
    "https://www.googleapis.com/auth/chat.users.readstate",
    "https://www.googleapis.com/auth/userinfo.email",
]

DEFAULT_BOT_SCOPES = [
    "https://www.googleapis.com/auth/chat.bot",
]

SAPISID_COOKIE_NAMES = ("SAPISID", "__Secure-3PAPISID", "__Secure-1PAPISID")
ANTIGRAVITY_PLUGIN_NAME = "roshi-google-chat-mcp"
AUTH_PREFS_FILENAME = "auth_preferences.json"
_REPO_ROOT = Path(__file__).resolve().parent.parent


def _normalize_labels(labels: list[str] | tuple[str, ...] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in labels or []:
        cleaned = str(raw).strip()
        if not cleaned:
            continue
        low = cleaned.lower()
        if low not in seen:
            seen.add(low)
            out.append(cleaned)
    return out


def _read_dotenv_file(dotenv_path: Path | str | None = None) -> dict[str, str]:
    """Read simple KEY=VALUE entries from ~/.env without logging or exposing raw secrets."""
    if dotenv_path is not None:
        path = Path(dotenv_path).expanduser()
    else:
        env_override = os.environ.get("ROSHI_DOTENV_PATH", "").strip()
        path = Path(env_override).expanduser() if env_override else (Path.home() / ".env")
    if not path.exists() or not path.is_file():
        return {}
    values: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("export "):
                s = s[7:].strip()
            if "=" not in s:
                continue
            key, val = s.split("=", 1)
            key = key.strip()
            val = val.strip()
            if not key:
                continue
            if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
                val = val[1:-1]
            values[key] = val
    except OSError:
        return {}
    return values


def get_env_secret(key: str, *, dotenv_path: Path | str | None = None) -> str:
    """Resolve a secret from os.environ first, falling back to ~/.env (never logged)."""
    val = os.environ.get(key, "").strip()
    if val:
        return val
    return _read_dotenv_file(dotenv_path).get(key, "").strip()


def get_env_access_token(*, dotenv_path: Path | str | None = None) -> str:
    """Return optional env Bearer token from GCHAT_ACCESS_TOKEN or GCLI_ACCESS_TOKEN (env or ~/.env)."""
    for key in ("GCHAT_ACCESS_TOKEN", "GCLI_ACCESS_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    dotenv = _read_dotenv_file(dotenv_path)
    for key in ("GCHAT_ACCESS_TOKEN", "GCLI_ACCESS_TOKEN"):
        val = dotenv.get(key, "").strip()
        if val:
            return val
    return ""


def get_env_webhook_url(*, dotenv_path: Path | str | None = None) -> str:
    """Return optional default Google Chat Incoming Webhook URL from GCHAT_WEBHOOK_URL (env or ~/.env)."""
    return get_env_secret("GCHAT_WEBHOOK_URL", dotenv_path=dotenv_path)


def get_active_env_account() -> str:
    """Return the active account override from ROSHI_ACCOUNT or AGY_ACCOUNT, if set."""
    return (os.environ.get("ROSHI_ACCOUNT") or os.environ.get("AGY_ACCOUNT") or "").strip()


def get_env_sources_summary(*, dotenv_path: Path | str | None = None) -> dict[str, Any]:
    """Return safe, zero-secret metadata about active environment auth/account overrides."""
    return {
        "gchat_access_token_set": bool(get_env_access_token(dotenv_path=dotenv_path)),
        "gchat_webhook_url_set": bool(get_env_webhook_url(dotenv_path=dotenv_path)),
        "active_env_account": get_active_env_account() or None,
    }


def slugify_account(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "").strip().lower()).strip("_.")
    return slug or "default"


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _atomic_write_json(path: Path, data: Any) -> None:
    from .config_store import atomic_write_json

    atomic_write_json(path, data, indent=2, ensure_ascii=False, mode=0o600)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _browser_specs_for_platform() -> list[dict[str, Any]]:
    """Canonical installed-browser detection table across Windows, macOS, and Linux."""
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    if sys.platform == "win32":
        return [
            {
                "id": "chrome",
                "name": "Google Chrome",
                "playwright_channel": "chrome",
                "is_chromium": True,
                "paths": [
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                    str(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe"),
                ],
                "bins": ["chrome", "google-chrome"],
            },
            {
                "id": "brave",
                "name": "Brave",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": [
                    r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
                    r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
                    str(Path(local_app) / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe"),
                ],
                "bins": ["brave", "brave-browser"],
            },
            {
                "id": "msedge",
                "name": "Microsoft Edge",
                "playwright_channel": "msedge",
                "is_chromium": True,
                "paths": [
                    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                    str(Path(local_app) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
                ],
                "bins": ["msedge", "microsoft-edge"],
            },
            {
                "id": "vivaldi",
                "name": "Vivaldi",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": [
                    str(Path(local_app) / "Vivaldi" / "Application" / "vivaldi.exe"),
                    r"C:\Program Files\Vivaldi\Application\vivaldi.exe",
                ],
                "bins": ["vivaldi"],
            },
            {
                "id": "opera",
                "name": "Opera",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": [
                    str(Path(local_app) / "Programs" / "Opera" / "opera.exe"),
                    str(Path(local_app) / "Programs" / "Opera GX" / "opera.exe"),
                ],
                "bins": ["opera"],
            },
            {
                "id": "chromium",
                "name": "Chromium",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": [
                    str(Path(local_app) / "Chromium" / "Application" / "chrome.exe"),
                ],
                "bins": ["chromium", "chromium-browser"],
            },
            {
                "id": "firefox",
                "name": "Mozilla Firefox",
                "playwright_channel": None,
                "is_chromium": False,
                "paths": [
                    r"C:\Program Files\Mozilla Firefox\firefox.exe",
                    r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
                    str(Path(local_app) / "Mozilla Firefox" / "firefox.exe"),
                ],
                "bins": ["firefox"],
            },
        ]
    if sys.platform == "darwin":
        return [
            {
                "id": "chrome",
                "name": "Google Chrome",
                "playwright_channel": "chrome",
                "is_chromium": True,
                "paths": ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
                "bins": ["google-chrome", "chrome"],
            },
            {
                "id": "brave",
                "name": "Brave",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": ["/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"],
                "bins": ["brave-browser", "brave"],
            },
            {
                "id": "msedge",
                "name": "Microsoft Edge",
                "playwright_channel": "msedge",
                "is_chromium": True,
                "paths": ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"],
                "bins": ["microsoft-edge", "msedge"],
            },
            {
                "id": "vivaldi",
                "name": "Vivaldi",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": ["/Applications/Vivaldi.app/Contents/MacOS/Vivaldi"],
                "bins": ["vivaldi"],
            },
            {
                "id": "opera",
                "name": "Opera",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": ["/Applications/Opera.app/Contents/MacOS/Opera"],
                "bins": ["opera"],
            },
            {
                "id": "chromium",
                "name": "Chromium",
                "playwright_channel": None,
                "is_chromium": True,
                "paths": ["/Applications/Chromium.app/Contents/MacOS/Chromium"],
                "bins": ["chromium"],
            },
            {
                "id": "firefox",
                "name": "Mozilla Firefox",
                "playwright_channel": None,
                "is_chromium": False,
                "paths": ["/Applications/Firefox.app/Contents/MacOS/firefox"],
                "bins": ["firefox"],
            },
            {
                "id": "safari",
                "name": "Safari",
                "playwright_channel": None,
                "is_chromium": False,
                "paths": ["/Applications/Safari.app/Contents/MacOS/Safari"],
                "bins": [],
            },
        ]
    return [
        {
            "id": "chrome",
            "name": "Google Chrome",
            "playwright_channel": "chrome",
            "is_chromium": True,
            "paths": ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable"],
            "bins": ["google-chrome", "google-chrome-stable", "chrome"],
        },
        {
            "id": "brave",
            "name": "Brave",
            "playwright_channel": None,
            "is_chromium": True,
            "paths": ["/usr/bin/brave-browser", "/usr/bin/brave"],
            "bins": ["brave-browser", "brave"],
        },
        {
            "id": "msedge",
            "name": "Microsoft Edge",
            "playwright_channel": "msedge",
            "is_chromium": True,
            "paths": ["/usr/bin/microsoft-edge", "/usr/bin/microsoft-edge-stable"],
            "bins": ["microsoft-edge", "microsoft-edge-stable", "msedge"],
        },
        {
            "id": "vivaldi",
            "name": "Vivaldi",
            "playwright_channel": None,
            "is_chromium": True,
            "paths": ["/usr/bin/vivaldi", "/usr/bin/vivaldi-stable"],
            "bins": ["vivaldi", "vivaldi-stable"],
        },
        {
            "id": "opera",
            "name": "Opera",
            "playwright_channel": None,
            "is_chromium": True,
            "paths": ["/usr/bin/opera"],
            "bins": ["opera"],
        },
        {
            "id": "chromium",
            "name": "Chromium",
            "playwright_channel": None,
            "is_chromium": True,
            "paths": ["/usr/bin/chromium", "/usr/bin/chromium-browser"],
            "bins": ["chromium", "chromium-browser"],
        },
        {
            "id": "firefox",
            "name": "Mozilla Firefox",
            "playwright_channel": None,
            "is_chromium": False,
            "paths": ["/usr/bin/firefox"],
            "bins": ["firefox"],
        },
    ]


def _discover_windows_registry_browsers() -> list[dict[str, Any]]:
    """Discover any additional registered Windows browsers via StartMenuInternet (excluding legacy IE)."""
    if sys.platform != "win32":
        return []
    try:
        import winreg
    except ImportError:
        return []

    discovered: list[dict[str, Any]] = []
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            base = winreg.OpenKey(root, r"SOFTWARE\Clients\StartMenuInternet")
        except OSError:
            continue
        with base:
            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(base, idx)
                    idx += 1
                except OSError:
                    break
                if sub_name.upper() == "IEXPLORE.EXE":
                    continue
                try:
                    with winreg.OpenKey(base, sub_name) as sk:
                        try:
                            display_name = str(winreg.QueryValue(sk, None) or sub_name).strip()
                        except OSError:
                            display_name = sub_name
                    with winreg.OpenKey(base, rf"{sub_name}\shell\open\command") as ck:
                        raw_cmd = str(winreg.QueryValue(ck, None) or "").strip()
                except OSError:
                    continue
                if not raw_cmd:
                    continue
                if raw_cmd.startswith('"') and '"' in raw_cmd[1:]:
                    exe_path = raw_cmd[1 : raw_cmd.index('"', 1)]
                else:
                    exe_path = raw_cmd.split()[0]
                if not exe_path or not Path(exe_path).is_file():
                    continue
                low_exe = exe_path.lower()
                if low_exe.endswith("iexplore.exe"):
                    continue
                low_name = f"{display_name} {Path(exe_path).stem}".lower()
                is_chromium = any(
                    tok in low_name
                    for tok in ("chrome", "edge", "brave", "vivaldi", "opera", "chromium", "arc", "thorium", "zen")
                ) and "firefox" not in low_name
                if "chrome" in low_name and "chromium" not in low_name:
                    bid, ch = "chrome", "chrome"
                elif "edge" in low_name:
                    bid, ch = "msedge", "msedge"
                elif "brave" in low_name:
                    bid, ch = "brave", None
                elif "vivaldi" in low_name:
                    bid, ch = "vivaldi", None
                elif "opera" in low_name:
                    bid, ch = "opera", None
                elif "firefox" in low_name or "waterfox" in low_name or "librewolf" in low_name:
                    bid, ch = slugify_account(display_name), None
                    is_chromium = False
                else:
                    bid, ch = slugify_account(display_name), None
                discovered.append(
                    {
                        "id": bid,
                        "name": display_name or bid,
                        "executable_path": str(Path(exe_path)),
                        "playwright_channel": ch,
                        "is_chromium": is_chromium,
                        "supports_web_session": is_chromium,
                        "supports_oauth": True,
                        "supports_app_window": is_chromium,
                        "source": "windows_registry",
                    }
                )
    return discovered


def _browser_user_data_dirs(browser_id: str) -> list[Path]:
    """Return standard OS user-data directories where Chromium writes `DevToolsActivePort`."""
    bid = (browser_id or "").strip().lower()
    if sys.platform == "win32":
        local_app = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        mapping = {
            "chrome": [local_app / "Google" / "Chrome" / "User Data"],
            "msedge": [local_app / "Microsoft" / "Edge" / "User Data"],
            "brave": [local_app / "BraveSoftware" / "Brave-Browser" / "User Data"],
            "vivaldi": [local_app / "Vivaldi" / "User Data"],
            "opera": [
                Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
                / "Opera Software"
                / "Opera Stable",
            ],
            "chromium": [local_app / "Chromium" / "User Data"],
        }
        return mapping.get(bid, [])
    if sys.platform == "darwin":
        app_sup = Path.home() / "Library" / "Application Support"
        mapping = {
            "chrome": [app_sup / "Google" / "Chrome"],
            "msedge": [app_sup / "Microsoft Edge"],
            "brave": [app_sup / "BraveSoftware" / "Brave-Browser"],
            "vivaldi": [app_sup / "Vivaldi"],
            "chromium": [app_sup / "Chromium"],
        }
        return mapping.get(bid, [])
    cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    mapping = {
        "chrome": [cfg / "google-chrome"],
        "msedge": [cfg / "microsoft-edge"],
        "brave": [cfg / "BraveSoftware" / "Brave-Browser"],
        "vivaldi": [cfg / "vivaldi"],
        "chromium": [cfg / "chromium"],
    }
    return mapping.get(bid, [])


def detect_live_browser_cdp(browser_id: str) -> dict[str, Any] | None:
    """Detect an active user-consented `DevToolsActivePort` (e.g. Chrome's `chrome://inspect/#remote-debugging`).

    Verifies the local loopback port is actually listening so stale files from closed browsers are ignored.
    SECURITY: Never expose `ws_url` / `ws_path` in public API responses or logs.
    """
    for udir in _browser_user_data_dirs(browser_id):
        port_file = udir / "DevToolsActivePort"
        if not port_file.is_file():
            continue
        try:
            lines = [ln.strip() for ln in port_file.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
            if len(lines) < 2:
                continue
            port = int(lines[0])
            ws_path = lines[1]
            if not (1 <= port <= 65535) or not ws_path.startswith("/"):
                continue
            with socket.create_connection(("127.0.0.1", port), timeout=0.35):
                pass
            return {
                "browser_id": browser_id,
                "port": port,
                "ws_url": f"ws://127.0.0.1:{port}{ws_path}",
                "source": "devtools_active_port",
            }
        except (OSError, ValueError):
            continue
    return None


def _has_devtools_port_file(browser_id: str) -> bool:
    """Return True if the browser's user-data directory has a `DevToolsActivePort` file (even if currently closed)."""
    return any((udir / "DevToolsActivePort").is_file() for udir in _browser_user_data_dirs(browser_id))


def _wake_live_browser_for_cdp(
    browser_id: str,
    *,
    wake_url: str = f"{CHAT_WEB_ORIGIN}/",
    state_dir: Path | str | None = None,
    wait_seconds: float = 8.0,
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> dict[str, Any] | None:
    """Wake or open the user's real browser directly into the resolved `--profile-directory` and target URL.

    Never gets stuck when the browser is closed (even if no `DevToolsActivePort` file exists yet):
    launches Chrome/Edge/Brave directly to `wake_url` in the desired profile and waits for CDP.
    """
    live = detect_live_browser_cdp(browser_id)
    if live is not None:
        return live
    open_url_in_browser(
        wake_url,
        browser=browser_id,
        state_dir=state_dir,
        profile_directory=profile_directory,
        account_hint=account_hint,
    )
    deadline = time.time() + max(2.0, float(wait_seconds))
    while time.time() < deadline:
        live = detect_live_browser_cdp(browser_id)
        if live is not None:
            return live
        time.sleep(0.4)
    return None


def get_remote_debugging_url(browser_id: str) -> str:
    """Return the built-in browser URL for enabling user-consented remote debugging."""
    bid = (browser_id or "").strip().lower()
    if bid == "msedge":
        return "edge://inspect/#remote-debugging"
    return "chrome://inspect/#remote-debugging"


def _resolve_active_dashboard_port(state_dir: Path | str | None = None) -> int:
    """Read configured local dashboard port from `<state_dir>/hosting.json` (default 8788)."""
    sdir = _resolve_prefs_state_dir(state_dir)
    cfg_path = sdir / "hosting.json"
    if cfg_path.is_file():
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("port"):
                p = int(raw["port"])
                if 1 <= p <= 65535:
                    return p
        except Exception:
            pass
    return 8788


def _is_isolated_desktop() -> bool:
    """Return True if the current process runs inside an isolated Windows desktop (e.g., `exebox-*`)."""
    try:
        from .browser_profiles import is_isolated_windows_desktop

        if is_isolated_windows_desktop():
            return True
    except Exception:
        pass
    try:
        from .desktop_app import get_desktop_session_info

        return not bool(get_desktop_session_info().get("is_interactive_default", True))
    except Exception:
        return False


def _post_loopback_auth_endpoint(
    path: str,
    payload: dict[str, Any],
    *,
    state_dir: Path | str | None = None,
    timeout: float = 3.0,
) -> dict[str, Any] | None:
    """Delegate a GUI browser action to the Default-desktop local daemon when invoked from an isolated desktop."""
    sdir = _resolve_prefs_state_dir(state_dir)
    if state_dir is not None and not (sdir / "hosting.json").is_file():
        return None
    port = _resolve_active_dashboard_port(sdir)
    url = f"http://127.0.0.1:{port}{path}"
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            if isinstance(parsed, dict):
                parsed["delegated_via_loopback"] = True
                return parsed
    except Exception:
        return None
    return None


def bring_browser_window_to_front(
    browser_id: str | None = None,
    *,
    state_dir: Path | str | None = None,
    delegated: bool = False,
) -> dict[str, Any]:
    """Gently surface the user's running browser window so Chrome 144+'s 'Allow remote debugging?' prompt is visible."""
    bid = (browser_id or "chrome").strip().lower() or "chrome"
    if not delegated and _is_isolated_desktop():
        delegated_res = _post_loopback_auth_endpoint(
            "/api/v1/auth/focus-browser",
            {"browser": bid},
            state_dir=state_dir,
        )
        if delegated_res is not None:
            return delegated_res
        return {"focused": False, "browser": bid, "reason": "isolated_desktop_daemon_offline"}

    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            user32 = ctypes.windll.user32
            markers_map = {
                "chrome": ("google chrome", " - chrome"),
                "msedge": ("microsoft edge", " - edge"),
                "brave": ("brave",),
                "vivaldi": ("vivaldi",),
                "opera": ("opera",),
                "chromium": ("chromium",),
            }
            markers = markers_map.get(bid, ("google chrome", "chrome"))
            matched_hwnds: list[int] = []

            @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
            def _enum_cb(hwnd: int, _lparam: int) -> bool:
                if not user32.IsWindowVisible(hwnd):
                    return True
                length = user32.GetWindowTextLengthW(hwnd)
                if length <= 0:
                    return True
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                title = (buf.value or "").lower()
                if any(m in title for m in markers):
                    matched_hwnds.append(hwnd)
                return True

            user32.EnumWindows(_enum_cb, 0)
            if matched_hwnds:
                hwnd = matched_hwnds[0]
                if user32.IsIconic(hwnd):
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                user32.SetForegroundWindow(hwnd)
                return {"focused": True, "browser": bid, "hwnd": int(hwnd)}
        except Exception:
            pass
    elif sys.platform == "darwin":
        app_map = {
            "chrome": "Google Chrome",
            "msedge": "Microsoft Edge",
            "brave": "Brave Browser",
            "vivaldi": "Vivaldi",
            "opera": "Opera",
            "chromium": "Chromium",
        }
        app_name = app_map.get(bid)
        if app_name:
            try:
                subprocess.Popen(
                    ["osascript", "-e", f'tell application "{app_name}" to activate'],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return {"focused": True, "browser": bid}
            except OSError:
                pass
    return {"focused": False, "browser": bid}


def open_remote_debugging_setup(
    browser: str | None = None,
    *,
    state_dir: Path | str | None = None,
    force_open: bool = False,
    delegated: bool = False,
) -> dict[str, Any]:
    """Open the browser's built-in remote debugging settings page so the user can toggle 1-click live sign-in."""
    chosen = resolve_browser_choice(browser, state_dir=state_dir, require_chromium=True)
    bid = str(chosen.get("id") or "chrome")
    bname = str(chosen.get("name") or "Google Chrome")
    inspect_url = get_remote_debugging_url(bid)
    already_ready = bool(detect_live_browser_cdp(bid))
    opened = False
    delegated_via_loopback = False
    if force_open or not already_ready:
        if not delegated and _is_isolated_desktop():
            delegated_res = _post_loopback_auth_endpoint(
                "/api/v1/auth/open-remote-debugging",
                {"browser": bid, "force_open": bool(force_open)},
                state_dir=state_dir,
            )
            if delegated_res is not None:
                opened = bool(delegated_res.get("opened_in_browser"))
                delegated_via_loopback = True
        if not delegated_via_loopback:
            open_res = open_url_in_browser(inspect_url, browser=bid, state_dir=state_dir)
            opened = bool(open_res.get("opened"))
    return {
        "status": "already_ready" if (already_ready and not force_open) else "opened_setup_page",
        "live_attach_ready": already_ready,
        "opened_in_browser": opened,
        "delegated_via_loopback": delegated_via_loopback,
        "browser": bid,
        "browser_name": bname,
        "inspect_url": inspect_url,
        "instructions": [
            f"1. In the {bname} tab that just opened ({inspect_url}), check 'Allow remote debugging for this browser instance'.",
            f"2. Return to Roshi's Account Access Setup (or ask your AI assistant to proceed) — it will detect {bname} automatically.",
            f"3. Click 'Sign In in Live {bname}' and click 'Allow' when {bname} prompts; chat.google.com opens in your already signed-in profile with zero password typing.",
        ],
    }


def detect_installed_browsers() -> list[dict[str, Any]]:
    """Detect all installed system browsers (Chrome first, then Brave, Edge, Vivaldi, Opera, Chromium, Firefox)."""
    found: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_exes: set[str] = set()

    for spec in _browser_specs_for_platform():
        exe_found: str | None = None
        src = "known_path"
        for p in spec["paths"]:
            if Path(p).is_file():
                exe_found = p
                break
        if not exe_found:
            for b in spec["bins"]:
                w = shutil.which(b)
                if w:
                    exe_found = w
                    src = "path"
                    break
        if exe_found:
            norm_exe = os.path.normcase(str(Path(exe_found)))
            if spec["id"] in seen_ids or norm_exe in seen_exes:
                continue
            seen_ids.add(spec["id"])
            seen_exes.add(norm_exe)
            is_chromium = bool(spec["is_chromium"])
            found.append(
                {
                    "id": spec["id"],
                    "name": spec["name"],
                    "executable_path": str(exe_found),
                    "playwright_channel": spec["playwright_channel"],
                    "is_chromium": is_chromium,
                    "supports_web_session": is_chromium,
                    "supports_oauth": True,
                    "supports_app_window": is_chromium,
                    "live_attach_ready": bool(is_chromium and detect_live_browser_cdp(spec["id"])),
                    "remote_debugging_url": get_remote_debugging_url(spec["id"]) if is_chromium else "",
                    "source": src,
                }
            )

    for reg_entry in _discover_windows_registry_browsers():
        norm_exe = os.path.normcase(str(Path(reg_entry["executable_path"])))
        if reg_entry["id"] in seen_ids or norm_exe in seen_exes:
            continue
        seen_ids.add(reg_entry["id"])
        seen_exes.add(norm_exe)
        reg_entry["live_attach_ready"] = bool(
            reg_entry.get("is_chromium") and detect_live_browser_cdp(str(reg_entry["id"]))
        )
        reg_entry["remote_debugging_url"] = (
            get_remote_debugging_url(str(reg_entry["id"])) if reg_entry.get("is_chromium") else ""
        )
        found.append(reg_entry)

    return found


def _resolve_prefs_state_dir(state_dir: Path | str | None = None) -> Path:
    from .config_store import resolve_state_dir

    return resolve_state_dir(state_dir)


def load_auth_preferences(state_dir: Path | str | None = None) -> dict[str, Any]:
    path = _resolve_prefs_state_dir(state_dir) / AUTH_PREFS_FILENAME
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def get_preferred_browser(
    state_dir: Path | str | None = None,
    *,
    account: str | None = None,
) -> str | None:
    """Return the user's saved preferred sign-in browser id (e.g. 'chrome', 'msedge', 'brave', 'firefox')."""
    from .config_store import get_effective_value

    sdir = _resolve_prefs_state_dir(state_dir)
    cfg_val = get_effective_value("preferred_browser", state_dir=sdir, account=account)
    if isinstance(cfg_val, str) and cfg_val.strip():
        return cfg_val.strip()
    val = str(load_auth_preferences(sdir).get("preferred_browser") or "").strip()
    return val or None


def set_preferred_browser(
    browser: str | None,
    *,
    state_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Persist the user's preferred sign-in browser in `<state_dir>/auth_preferences.json`."""
    sdir = _resolve_prefs_state_dir(state_dir)
    path = sdir / AUTH_PREFS_FILENAME
    prefs = load_auth_preferences(sdir)
    cleaned = (browser or "").strip()
    if not cleaned or cleaned.lower() == "auto":
        prefs.pop("preferred_browser", None)
        resolved = resolve_browser_choice(None, state_dir=sdir, require_chromium=False)
    else:
        resolved = resolve_browser_choice(cleaned, state_dir=sdir, require_chromium=False)
        prefs["preferred_browser"] = resolved["id"]
    prefs["updated_at"] = _now_iso()
    _atomic_write_json(path, prefs)
    return {
        "preferred_browser": prefs.get("preferred_browser"),
        "effective_browser": resolved,
        "browsers": detect_installed_browsers(),
    }


def _match_browser_entry(browser: str, installed: list[dict[str, Any]]) -> dict[str, Any] | None:
    raw = browser.strip()
    low = raw.lower()
    aliases = {
        "google chrome": "chrome",
        "google-chrome": "chrome",
        "edge": "msedge",
        "microsoft edge": "msedge",
        "microsoft-edge": "msedge",
        "brave browser": "brave",
        "brave-browser": "brave",
        "mozilla firefox": "firefox",
    }
    target_id = aliases.get(low, low)
    for b in installed:
        if b["id"].lower() == target_id or b["name"].lower() == low:
            return dict(b)
    # Explicit executable path support
    cand_path = Path(raw).expanduser()
    if cand_path.is_file():
        stem = cand_path.stem.lower()
        is_chromium = any(k in stem for k in ("chrome", "edge", "msedge", "brave", "vivaldi", "opera", "chromium"))
        ch = "chrome" if stem == "chrome" else ("msedge" if stem == "msedge" else None)
        return {
            "id": str(cand_path),
            "name": cand_path.name,
            "executable_path": str(cand_path),
            "playwright_channel": ch,
            "is_chromium": is_chromium,
            "supports_web_session": is_chromium,
            "supports_oauth": True,
            "supports_app_window": is_chromium,
            "source": "custom_path",
        }
    return None


def resolve_browser_choice(
    browser: str | None = None,
    *,
    state_dir: Path | str | None = None,
    require_chromium: bool = False,
) -> dict[str, Any]:
    """Resolve an explicit or saved browser preference into a concrete installed browser descriptor."""
    installed = detect_installed_browsers()
    explicit = (browser or "").strip()
    saved = get_preferred_browser(state_dir) if not explicit else None
    requested = explicit or saved or ""

    if requested.lower() in ("", "auto"):
        pool = [b for b in installed if b.get("is_chromium")] if require_chromium else installed
        if pool:
            return dict(pool[0])
        return {
            "id": "playwright-chromium" if require_chromium else "system",
            "name": "Playwright Chromium" if require_chromium else "System Default Browser",
            "executable_path": None,
            "playwright_channel": None,
            "is_chromium": require_chromium,
            "supports_web_session": require_chromium,
            "supports_oauth": True,
            "supports_app_window": False,
            "source": "fallback",
        }

    if requested.lower() == "system":
        if require_chromium:
            chromiums = [b for b in installed if b.get("is_chromium")]
            if chromiums:
                return dict(chromiums[0])
            return {
                "id": "playwright-chromium",
                "name": "Playwright Chromium",
                "executable_path": None,
                "playwright_channel": None,
                "is_chromium": True,
                "supports_web_session": True,
                "supports_oauth": True,
                "supports_app_window": False,
                "source": "fallback",
            }
        return {
            "id": "system",
            "name": "System Default Browser",
            "executable_path": None,
            "playwright_channel": None,
            "is_chromium": False,
            "supports_web_session": False,
            "supports_oauth": True,
            "supports_app_window": False,
            "source": "system_default",
        }

    matched = _match_browser_entry(requested, installed)
    if matched is None:
        if explicit:
            avail = ", ".join(f"{b['id']} ({b['name']})" for b in installed) or "none detected"
            raise ValueError(
                f"Requested browser {explicit!r} was not found on this system. Available browsers: {avail}."
            )
        # Saved preference is no longer installed — gracefully fall back to auto
        return resolve_browser_choice(None, state_dir=state_dir, require_chromium=require_chromium)

    if require_chromium and not matched.get("is_chromium"):
        if explicit:
            chromiums = ", ".join(b["name"] for b in installed if b.get("is_chromium")) or "Chrome/Edge/Brave"
            raise ValueError(
                f"{matched['name']} does not support isolated Chromium Web Session capture. "
                f"Use {matched['name']} with Workspace OAuth 2.0 mode, or pick a Chromium browser ({chromiums}) for Zero-GCP Web Session."
            )
        chromiums = [b for b in installed if b.get("is_chromium")]
        if chromiums:
            return dict(chromiums[0])
    return matched


def open_url_in_browser(
    url: str,
    *,
    browser: str | None = None,
    state_dir: Path | str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
    mcp_id: str = "roshi-google-chat-mcp",
) -> dict[str, Any]:
    """Open a URL directly in the resolved `--profile-directory` of the user's chosen system browser.

    Works whether the browser is closed or already running, never opens `about:blank`, and uses zero
    unsupported/automation flags. Delegates via Server Manager when invoked from an isolated Windows desktop.
    """
    from .browser_profiles import (
        is_isolated_windows_desktop,
        resolve_profile_for_account,
        try_delegate_open_via_server_manager,
    )

    chosen = resolve_browser_choice(browser, state_dir=state_dir, require_chromium=False)
    bid = str(chosen.get("id") or "chrome").lower()
    resolved = resolve_profile_for_account(
        account_hint=account_hint,
        profile_directory=profile_directory,
        browser_id=bid,
        mcp_id=mcp_id,
    )
    target_profile = resolved.get("profile_directory")

    if is_isolated_windows_desktop():
        delegated = try_delegate_open_via_server_manager(
            url,
            browser_id=bid,
            profile_directory=target_profile,
            account_hint=account_hint,
            mcp_id=mcp_id,
        )
        if delegated is not None:
            return {"opened": True, "browser": chosen, "profile_directory": target_profile, "delegated": True}

    exe = chosen.get("executable_path")
    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    else:
        popen_kwargs["start_new_session"] = True

    if exe and Path(exe).is_file():
        cmd = [exe]
        if target_profile and chosen.get("is_chromium", True):
            cmd.append(f"--profile-directory={target_profile}")
        cmd.append(url)
        try:
            subprocess.Popen(cmd, **popen_kwargs)
            return {"opened": True, "browser": chosen, "profile_directory": target_profile}
        except OSError:
            pass

    if sys.platform == "darwin" and chosen.get("id") not in ("system", "fallback"):
        mac_app_names = {
            "chrome": "Google Chrome",
            "msedge": "Microsoft Edge",
            "brave": "Brave Browser",
            "firefox": "Firefox",
            "safari": "Safari",
            "vivaldi": "Vivaldi",
            "opera": "Opera",
            "chromium": "Chromium",
        }
        app_name = mac_app_names.get(bid, str(chosen.get("name") or ""))
        if app_name:
            try:
                mac_cmd = ["open", "-a", app_name]
                if target_profile and chosen.get("is_chromium", True):
                    mac_cmd += ["--args", f"--profile-directory={target_profile}", url]
                else:
                    mac_cmd.append(url)
                subprocess.Popen(mac_cmd, **popen_kwargs)
                return {"opened": True, "browser": chosen, "profile_directory": target_profile}
            except OSError:
                pass

    webbrowser.open(url)
    return {"opened": True, "browser": chosen, "profile_directory": target_profile}


def detect_system_browser_channel(
    browser: str | None = None,
    *,
    state_dir: Path | str | None = None,
) -> tuple[str | None, str | None]:
    """Detect preferred installed Chromium browser channel/path so Playwright doesn't require a large download."""
    try:
        chosen = resolve_browser_choice(browser, state_dir=state_dir, require_chromium=True)
        return chosen.get("playwright_channel"), chosen.get("executable_path")
    except ValueError:
        return None, None


def mask_webhook_url(url: str) -> str:
    """Mask secret `key=` and `token=` query params while preserving host and space path."""
    try:
        parsed = urllib.parse.urlsplit(url)
        q = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        masked_parts = [
            f"{urllib.parse.quote_plus(k)}=***"
            if k.lower() in ("key", "token", "secret")
            else urllib.parse.urlencode([(k, v)])
            for k, v in q
        ]
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, "&".join(masked_parts), "")
        )
    except Exception:
        return "<masked-webhook-url>"


@dataclass
class AccountProfile:
    alias: str
    mode: str = "oauth"  # 'oauth' | 'service_account' | 'web' | 'env'
    email: str = ""
    authuser: int = 0
    scopes: list[str] = field(default_factory=lambda: list(DEFAULT_OAUTH_SCOPES))
    subject: str = ""  # Optional Workspace delegation email for service_account
    credentials_file: str = ""
    token_file: str = ""
    profile_dir: str = ""
    cookies_file: str = ""
    last_verified_at: str = ""
    last_sync_at: str = ""
    labels: list[str] = field(default_factory=list)
    is_default: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def safe_dict(self, *, is_default: bool | None = None) -> dict[str, Any]:
        """Return account metadata safe to display (zero secrets)."""
        has_token = bool(self.token_file and Path(self.token_file).exists())
        if self.mode == "env":
            has_token = bool(get_env_access_token())
        return {
            "alias": self.alias,
            "mode": self.mode,
            "email": self.email,
            "authuser": self.authuser,
            "labels": list(self.labels),
            "is_default": self.is_default if is_default is None else bool(is_default),
            "scopes": list(self.scopes),
            "subject": self.subject,
            "has_credentials": bool(self.credentials_file and Path(self.credentials_file).exists()),
            "has_token": has_token,
            "has_cookies": bool(self.cookies_file and Path(self.cookies_file).exists()),
            "has_browser_profile": bool(self.profile_dir and Path(self.profile_dir).exists()),
            "browser": str(self.extra.get("browser", "") or "") if isinstance(self.extra, dict) else "",
            "last_verified_at": self.last_verified_at,
            "last_sync_at": self.last_sync_at,
        }


def resolve_account_hint(
    profile: AccountProfile | None,
    *,
    fallback: str | None = None,
) -> str | None:
    """Resolve the best TWiN's Bridge `account_hint`, always preferring a full `@`-email.

    Even when callers invoke tools by a friendly label or alias (e.g. `account='work'`),
    passing the resolved profile's full email address guarantees TWiN's Bridge matches
    the exact Chrome profile instead of colliding with the Default profile.
    """
    candidates: list[str] = []
    if profile is not None:
        if profile.email:
            candidates.append(str(profile.email).strip())
        if isinstance(profile.extra, dict):
            for key in ("profile_email", "email", "account_email", "gaia_email"):
                v = str(profile.extra.get(key) or "").strip()
                if v:
                    candidates.append(v)
        if profile.alias:
            candidates.append(str(profile.alias).strip())
        for lbl in profile.labels or []:
            s = str(lbl or "").strip()
            if s:
                candidates.append(s)
    if fallback:
        candidates.append(str(fallback).strip())

    # 1. Always prefer any full email containing '@'
    for cand in candidates:
        if "@" in cand and "." in cand.split("@", 1)[-1]:
            return cand
    for cand in candidates:
        if "@" in cand:
            return cand
    # 2. Fallback to first non-empty identifier if no email is known yet
    for cand in candidates:
        if cand:
            return cand
    return None


class AccountStore:
    """Manages multi-account Google Chat profiles, OAuth tokens, and web profiles."""

    def __init__(self, state_dir: Path | str | None = None) -> None:
        env_dir = os.environ.get("ROSHI_GCHAT_STATE_DIR")
        self.state_dir = (
            Path(state_dir) if state_dir else (Path(env_dir) if env_dir else DEFAULT_STATE_DIR)
        )
        self.accounts_file = self.state_dir / "accounts.json"
        self.accounts_dir = self.state_dir / "accounts"
        self.webhooks_file = self.state_dir / "webhooks.json"
        self.shared_oauth_client_file = self.state_dir / "oauth_client.json"

    def _load_raw(self) -> dict[str, Any]:
        if self.accounts_file.exists():
            try:
                data = json.loads(self.accounts_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {"default_account": None, "accounts": {}}

    def _save_raw(self, data: dict[str, Any]) -> None:
        _atomic_write_json(self.accounts_file, data)

    def list_accounts(self) -> list[AccountProfile]:
        raw = self._load_raw()
        default_alias = self._resolve_default_alias(raw)
        out: list[AccountProfile] = []
        for alias, info in raw.get("accounts", {}).items():
            if isinstance(info, dict):
                out.append(self._from_dict(alias, info, default_alias=default_alias))
        return out

    def _resolve_default_alias(self, raw: dict[str, Any]) -> str | None:
        from .config_store import get_effective_value

        accounts = raw.get("accounts", {})
        cfg_default = get_effective_value("default_account", state_dir=self.state_dir)
        if isinstance(cfg_default, str) and cfg_default.strip():
            cand = cfg_default.strip()
            if cand in accounts:
                return cand
            cand_low = cand.lower()
            for alias, info in accounts.items():
                if alias.lower() == cand_low or str(info.get("email") or "").strip().lower() == cand_low:
                    return str(alias)
        default = raw.get("default_account")
        if default and default in accounts:
            return str(default)
        keys = list(accounts.keys())
        return keys[0] if keys else None

    def get_default_alias(self) -> str | None:
        return self._resolve_default_alias(self._load_raw())

    def set_default_account(self, account: str) -> AccountProfile:
        prof = self.get_account(account)
        if prof.mode == "env":
            raise ValueError("Cannot set the virtual 'env' token account as default.")
        raw = self._load_raw()
        raw["default_account"] = prof.alias
        self._save_raw(raw)
        prof.is_default = True
        return prof

    def add_label(self, account: str, label: str) -> AccountProfile:
        cleaned = (label or "").strip()
        if not cleaned:
            raise ValueError("Label cannot be empty.")
        prof = self.get_account(account)
        if prof.mode == "env":
            raise ValueError("Cannot add labels to the virtual 'env' token account.")
        raw = self._load_raw()
        info = raw.get("accounts", {}).get(prof.alias)
        if not isinstance(info, dict):
            raise LookupError(f"Unknown account {account!r}.")
        labels = _normalize_labels([*(info.get("labels") or []), cleaned])
        info["labels"] = labels
        self._save_raw(raw)
        return self._from_dict(prof.alias, info, default_alias=self._resolve_default_alias(raw))

    def remove_label(self, account: str, label: str) -> AccountProfile:
        cleaned = (label or "").strip()
        if not cleaned:
            raise ValueError("Label cannot be empty.")
        prof = self.get_account(account)
        if prof.mode == "env":
            raise ValueError("Cannot remove labels from the virtual 'env' token account.")
        raw = self._load_raw()
        info = raw.get("accounts", {}).get(prof.alias)
        if not isinstance(info, dict):
            raise LookupError(f"Unknown account {account!r}.")
        low = cleaned.lower()
        labels = [lbl for lbl in _normalize_labels(info.get("labels")) if lbl.lower() != low]
        info["labels"] = labels
        self._save_raw(raw)
        return self._from_dict(prof.alias, info, default_alias=self._resolve_default_alias(raw))

    def get_account(self, account: str | None = None) -> AccountProfile:
        raw = self._load_raw()
        accounts = raw.get("accounts", {})
        default_alias = self._resolve_default_alias(raw)
        env_override = get_active_env_account()
        explicit = account.strip() if isinstance(account, str) and account.strip() else ""
        target = explicit or env_override or default_alias

        if target and target.lower() == "env":
            if get_env_access_token():
                return AccountProfile(alias="env", mode="env", email="", is_default=(not accounts))
            if "env" not in accounts:
                raise LookupError(
                    "Environment account 'env' requested, but neither GCHAT_ACCESS_TOKEN nor "
                    "GCLI_ACCESS_TOKEN is set in the environment or ~/.env."
                )

        if not accounts:
            if not explicit and not env_override and get_env_access_token():
                return AccountProfile(alias="env", mode="env", email="", is_default=True)
            raise LookupError(
                "No Google Chat accounts are connected yet. Call `connect_account(...)` "
                "(mode='web' for zero-GCP login or mode='oauth' for Workspace REST API v1), "
                "or provide GCHAT_ACCESS_TOKEN."
            )

        if not target:
            raise LookupError("No default Google Chat account configured.")
        low = target.lower()

        # 1. Exact match by alias or email (case-insensitive)
        for alias, info in accounts.items():
            if not isinstance(info, dict):
                continue
            if alias.lower() == low or str(info.get("email", "")).lower() == low:
                return self._from_dict(alias, info, default_alias=default_alias)

        # 2. Match by label (case-insensitive)
        for alias, info in accounts.items():
            if not isinstance(info, dict):
                continue
            labels = _normalize_labels(info.get("labels"))
            if any(lbl.lower() == low for lbl in labels):
                return self._from_dict(alias, info, default_alias=default_alias)

        # 3. Match by slugified alias
        slug = slugify_account(target)
        if slug in accounts and isinstance(accounts[slug], dict):
            return self._from_dict(slug, accounts[slug], default_alias=default_alias)

        available = [
            f"{a} ({i.get('mode')}: {i.get('email', '')}"
            + (f", labels={i.get('labels')}" if i.get("labels") else "")
            + ")"
            for a, i in accounts.items()
            if isinstance(i, dict)
        ]
        raise LookupError(f"Unknown account {target!r}. Connected accounts: {available}")

    def upsert_account(self, profile: AccountProfile, *, make_default: bool = False) -> AccountProfile:
        raw = self._load_raw()
        accounts = raw.setdefault("accounts", {})
        slug = slugify_account(profile.alias)
        acct_dir = self.accounts_dir / slug
        acct_dir.mkdir(parents=True, exist_ok=True)
        existing = accounts.get(slug) if isinstance(accounts.get(slug), dict) else {}
        if not profile.profile_dir:
            profile.profile_dir = str(acct_dir / "browser_profile")
        if not profile.cookies_file:
            profile.cookies_file = str(acct_dir / "cookies.json")
        if not profile.token_file:
            profile.token_file = str(acct_dir / "token.json")
        profile.labels = _normalize_labels(profile.labels or existing.get("labels"))
        accounts[slug] = {
            "alias": slug,
            "mode": profile.mode,
            "email": profile.email,
            "authuser": int(profile.authuser),
            "scopes": list(profile.scopes),
            "subject": profile.subject,
            "credentials_file": profile.credentials_file,
            "token_file": profile.token_file,
            "profile_dir": profile.profile_dir,
            "cookies_file": profile.cookies_file,
            "last_verified_at": profile.last_verified_at,
            "last_sync_at": profile.last_sync_at,
            "labels": list(profile.labels),
            "extra": profile.extra,
        }
        if make_default or not raw.get("default_account"):
            raw["default_account"] = slug
        self._save_raw(raw)
        profile.alias = slug
        profile.is_default = raw.get("default_account") == slug
        return profile

    def remove_account(self, account: str) -> dict[str, Any]:
        prof = self.get_account(account)
        if prof.mode == "env":
            raise ValueError("Cannot remove the virtual 'env' token account; unset GCHAT_ACCESS_TOKEN instead.")
        raw = self._load_raw()
        raw.get("accounts", {}).pop(prof.alias, None)
        if raw.get("default_account") == prof.alias:
            remaining = list(raw.get("accounts", {}).keys())
            raw["default_account"] = remaining[0] if remaining else None
        self._save_raw(raw)
        return {"removed": prof.alias, "remaining_accounts": list(raw.get("accounts", {}).keys())}

    def save_token(self, profile: AccountProfile, token_data: dict[str, Any]) -> Path:
        path = Path(profile.token_file)
        write_encrypted_json(path, token_data, state_dir=self.state_dir)
        return path

    def load_token(self, profile: AccountProfile) -> dict[str, Any]:
        path = Path(profile.token_file)
        if not path.exists():
            return {}
        try:
            data = read_encrypted_json(path, state_dir=self.state_dir)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def save_cookies(self, profile: AccountProfile, cookies: list[dict[str, Any]]) -> Path:
        path = Path(profile.cookies_file)
        write_encrypted_json(path, cookies, state_dir=self.state_dir)
        return path

    def load_cookies_list(self, profile: AccountProfile) -> list[dict[str, Any]]:
        path = Path(profile.cookies_file)
        if not path.exists():
            return []
        try:
            data = read_encrypted_json(path, state_dir=self.state_dir)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def load_scoped_cookie_jar(self, profile: AccountProfile) -> httpx.Cookies:
        """Build a domain/path-scoped `httpx.Cookies` jar without flattening across subdomains."""
        return build_scoped_cookie_jar(self.load_cookies_list(profile))

    def _from_dict(
        self,
        alias: str,
        info: dict[str, Any],
        *,
        default_alias: str | None = None,
    ) -> AccountProfile:
        return AccountProfile(
            alias=alias,
            mode=str(info.get("mode", "oauth") or "oauth"),
            email=str(info.get("email", "")),
            authuser=int(info.get("authuser", 0) or 0),
            scopes=list(info.get("scopes") or DEFAULT_OAUTH_SCOPES),
            subject=str(info.get("subject", "")),
            credentials_file=str(info.get("credentials_file", "")),
            token_file=str(info.get("token_file", "")),
            profile_dir=str(info.get("profile_dir", "")),
            cookies_file=str(info.get("cookies_file", "")),
            last_verified_at=str(info.get("last_verified_at", "")),
            last_sync_at=str(info.get("last_sync_at", "")),
            labels=_normalize_labels(info.get("labels")),
            is_default=(alias == default_alias) if default_alias is not None else False,
            extra=dict(info.get("extra", {})) if isinstance(info.get("extra"), dict) else {},
        )

    # ------------------------------------------------------------------
    # Named Incoming Webhooks Registry
    # ------------------------------------------------------------------

    def _load_webhooks_raw(self) -> dict[str, dict[str, Any]]:
        if not self.webhooks_file.exists():
            return {}
        try:
            data = read_encrypted_json(self.webhooks_file, state_dir=self.state_dir)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_webhooks_raw(self, data: dict[str, dict[str, Any]]) -> None:
        write_encrypted_json(self.webhooks_file, data, state_dir=self.state_dir)

    def add_webhook(self, name: str, url: str, description: str = "") -> dict[str, Any]:
        slug = slugify_account(name)
        cleaned = url.strip()
        if not cleaned.startswith("https://"):
            raise ValueError("Webhook URL must start with https://")
        hooks = self._load_webhooks_raw()
        hooks[slug] = {
            "name": slug,
            "url": cleaned,
            "description": description.strip(),
            "added_at": _now_iso(),
        }
        self._save_webhooks_raw(hooks)
        return {
            "name": slug,
            "masked_url": mask_webhook_url(cleaned),
            "description": description.strip(),
            "added_at": hooks[slug]["added_at"],
        }

    def list_webhooks(self) -> list[dict[str, Any]]:
        hooks = self._load_webhooks_raw()
        return [
            {
                "name": name,
                "masked_url": mask_webhook_url(str(info.get("url", ""))),
                "description": str(info.get("description", "")),
                "added_at": str(info.get("added_at", "")),
            }
            for name, info in hooks.items()
            if isinstance(info, dict)
        ]

    def get_webhook_url(self, name_or_url: str | None = None) -> tuple[str, str]:
        cleaned = (name_or_url or "").strip()
        if cleaned.startswith("https://"):
            return ("inline", cleaned)
        hooks = self._load_webhooks_raw()
        if cleaned:
            slug = slugify_account(cleaned)
            if slug in hooks and hooks[slug].get("url"):
                return (slug, str(hooks[slug]["url"]))
        if not cleaned or cleaned.lower() in ("env", "default"):
            env_url = get_env_webhook_url()
            if env_url.startswith("https://"):
                return ("env", env_url)
        raise LookupError(
            f"Unknown webhook {name_or_url!r}. Registered webhooks: {sorted(hooks.keys())}"
        )

    def remove_webhook(self, name: str) -> dict[str, Any]:
        hooks = self._load_webhooks_raw()
        slug = slugify_account(name)
        if slug not in hooks:
            raise LookupError(f"Webhook {name!r} not found.")
        hooks.pop(slug)
        self._save_webhooks_raw(hooks)
        return {"removed": slug, "remaining": sorted(hooks.keys())}


# ----------------------------------------------------------------------
# OAuth 2.0 User Credentials + Service Account JWT + Web Session Login
# ----------------------------------------------------------------------


def _load_oauth_client_config(credentials_path: Path) -> dict[str, str]:
    raw = json.loads(credentials_path.read_text(encoding="utf-8"))
    block = raw.get("installed") or raw.get("web") or raw
    client_id = str(block.get("client_id", "")).strip()
    client_secret = str(block.get("client_secret", "")).strip()
    token_uri = str(block.get("token_uri", GOOGLE_TOKEN_URL)).strip() or GOOGLE_TOKEN_URL
    if not client_id:
        raise ValueError(f"OAuth credentials file {credentials_path} is missing 'client_id'.")
    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "token_uri": token_uri,
    }


def _fetch_userinfo_email(access_token: str, timeout: float = 15.0) -> str:
    try:
        with httpx.Client(timeout=timeout) as client:
            r = client.get(
                "https://www.googleapis.com/oauth2/v2/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if r.status_code == 200:
                return str(r.json().get("email", ""))
    except Exception:
        pass
    return ""


def _mask_client_id(client_id: str) -> str:
    s = client_id.strip()
    if len(s) <= 14:
        return s[:4] + "..." if len(s) > 4 else "***"
    return f"{s[:8]}...{s[-12:]}"


def _parse_oauth_json_file(path: Path) -> dict[str, Any] | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        block = raw.get("installed") or raw.get("web") or raw
        if not isinstance(block, dict):
            return None
        cid = str(block.get("client_id", "")).strip()
        if not cid or ".apps.googleusercontent.com" not in cid:
            # Accept non-standard test IDs only if client_secret is also present under installed/web
            if not (cid and ("installed" in raw or "web" in raw)):
                return None
        return raw
    except Exception:
        return None


def find_downloaded_oauth_json(search_dir: Path | str | None = None) -> Path | None:
    """Find the most recently modified Google OAuth desktop JSON in Downloads."""
    root = Path(search_dir).expanduser() if search_dir else (Path.home() / "Downloads")
    if not root.exists():
        return None
    candidates: list[Path] = []
    for pat in ("client_secret_*.json", "*oauth*.json", "credentials*.json"):
        for p in root.glob(pat):
            if p.is_file():
                candidates.append(p)
    # Deduplicate and sort newest first
    seen: set[Path] = set()
    unique: list[Path] = []
    for c in sorted(candidates, key=lambda x: x.stat().st_mtime, reverse=True):
        resolved = c.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(c)
    for cand in unique:
        if _parse_oauth_json_file(cand) is not None:
            return cand
    return None


def resolve_oauth_client_file(store: AccountStore, credentials_path: str | Path | None = None) -> Path:
    """Resolve an existing local OAuth Desktop client JSON from explicit path, shared client, or OAuth account."""
    if credentials_path:
        p = Path(credentials_path).expanduser().resolve()
        if not p.exists():
            raise FileNotFoundError(f"OAuth credentials file not found: {p}")
        return p
    if store.shared_oauth_client_file.exists():
        return store.shared_oauth_client_file
    for acct in store.list_accounts():
        if acct.mode == "oauth" and acct.credentials_file and Path(acct.credentials_file).exists():
            return Path(acct.credentials_file)
    raise FileNotFoundError(
        f"No local OAuth client JSON found at {store.shared_oauth_client_file}. "
        "Run `setup_oauth(...)` first to save your GCP Desktop OAuth client credentials."
    )


def write_antigravity_oauth_auth_json(
    credentials_path_or_dict: str | Path | dict[str, Any],
    plugin_dir: str | Path | None = None,
    *,
    scopes: list[str] | None = None,
) -> dict[str, Any]:
    """Write a local Antigravity oauth2 `auth.json` to the installed plugin directory (never inside the git repo).

    Lights up Antigravity's native `google OAUTH` multi-account Accounts tab locally using the user's
    own GCP Desktop OAuth client credentials. Sets mode 0600 on POSIX and never echoes `clientSecret`.
    """
    if plugin_dir is not None:
        target_dir = Path(plugin_dir).expanduser().resolve()
    else:
        env_plugin_dir = os.environ.get("ROSHI_ANTIGRAVITY_PLUGIN_DIR", "").strip()
        if env_plugin_dir:
            target_dir = Path(env_plugin_dir).expanduser().resolve()
        else:
            target_dir = (
                Path.home() / ".gemini" / "config" / "plugins" / ANTIGRAVITY_PLUGIN_NAME
            ).resolve()

    if target_dir == _REPO_ROOT or (target_dir / ".git").exists():
        raise ValueError(
            "Refusing to write OAuth client secrets into a git repository directory. "
            "Only the local installed Antigravity plugin directory is allowed."
        )

    if not target_dir.exists() or not target_dir.is_dir():
        return {
            "status": "skipped",
            "reason": "antigravity_plugin_dir_not_found",
            "plugin_dir": str(target_dir),
        }

    if isinstance(credentials_path_or_dict, dict):
        raw = credentials_path_or_dict
    else:
        src = Path(credentials_path_or_dict).expanduser().resolve()
        if not src.exists():
            raise FileNotFoundError(f"OAuth credentials file not found: {src}")
        raw = json.loads(src.read_text(encoding="utf-8"))

    if not isinstance(raw, dict):
        raise ValueError("OAuth credentials payload must be a JSON object.")
    block = raw.get("installed") or raw.get("web") or raw
    if not isinstance(block, dict):
        raise ValueError("Invalid OAuth credentials structure.")

    client_id = str(block.get("client_id", "")).strip()
    client_secret = str(block.get("client_secret", "")).strip()
    auth_uri = str(block.get("auth_uri") or GOOGLE_AUTH_URL).strip() or GOOGLE_AUTH_URL
    token_uri = str(block.get("token_uri") or GOOGLE_TOKEN_URL).strip() or GOOGLE_TOKEN_URL
    if not client_id or not client_secret:
        raise ValueError("OAuth credentials must include both 'client_id' and 'client_secret'.")

    use_scopes = list(scopes or DEFAULT_OAUTH_SCOPES)
    auth_payload = {
        "providers": {
            "google": {
                "type": "oauth2",
                "domains": [
                    "chat.googleapis.com",
                    "www.googleapis.com",
                ],
                "clis": [
                    ANTIGRAVITY_PLUGIN_NAME,
                ],
                "oauth2": {
                    "authorizeUrl": auth_uri,
                    "tokenUrl": token_uri,
                    "clientId": client_id,
                    "clientSecret": client_secret,
                    "scopes": use_scopes,
                },
                "delivery": "env",
                "env": {
                    "GCHAT_ACCESS_TOKEN": "{access_token}",
                },
                "identity": {
                    "url": "https://www.googleapis.com/oauth2/v2/userinfo",
                    "jsonPath": "email",
                },
            }
        }
    }

    target_file = target_dir / "auth.json"
    _atomic_write_json(target_file, auth_payload)
    return {
        "status": "synced",
        "path": str(target_file),
        "provider": "google",
        "client_id_masked": _mask_client_id(client_id),
        "scopes": use_scopes,
    }


def setup_oauth_client(
    store: AccountStore,
    *,
    credentials_path: str | Path | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    project_id: str = "",
    import_from_downloads: bool = False,
    downloads_dir: str | Path | None = None,
    enable_api_with_gcloud: bool = False,
    gcp_project: str | None = None,
    open_console: bool = False,
    connect_immediately: bool = False,
    alias: str | None = None,
    make_default: bool = False,
    timeout_seconds: int = 180,
    sync_antigravity_auth_json: bool = True,
    antigravity_plugin_dir: str | Path | None = None,
    browser: str | None = None,
) -> dict[str, Any]:
    """Create, import, or guide setup of a reusable Google Chat Desktop OAuth credentials.json.

    Saves the validated Desktop OAuth JSON privately to `~/.roshi-google-chat-mcp/oauth_client.json`
    (0600 on POSIX) so any Workspace account can sign in with `connect_account(mode='oauth')`
    without re-supplying `credentials_path`. Never echoes `client_secret`.
    """
    import subprocess

    gcloud_bin = shutil.which("gcloud")
    gcloud_result: dict[str, Any] | None = None
    active_project = (gcp_project or project_id or "").strip()

    if enable_api_with_gcloud:
        if not gcloud_bin:
            gcloud_result = {"status": "gcloud_not_found"}
        else:
            if not active_project:
                try:
                    proj_proc = subprocess.run(
                        [gcloud_bin, "config", "get-value", "project"],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    cand_proj = proj_proc.stdout.strip()
                    if cand_proj and cand_proj != "(unset)":
                        active_project = cand_proj
                except Exception:
                    pass
            cmd = [gcloud_bin, "services", "enable", "chat.googleapis.com"]
            if active_project:
                cmd.extend(["--project", active_project])
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                gcloud_result = {
                    "status": "enabled" if proc.returncode == 0 else "failed",
                    "project": active_project,
                    "returncode": proc.returncode,
                    "stderr": proc.stderr.strip()[:300],
                }
            except Exception as exc:
                gcloud_result = {"status": "error", "error": str(exc)}

    saved_payload: dict[str, Any] | None = None
    source_used = ""

    if client_id and client_secret:
        saved_payload = {
            "installed": {
                "client_id": client_id.strip(),
                "project_id": active_project or "roshi-google-chat-mcp",
                "auth_uri": GOOGLE_AUTH_URL,
                "token_uri": GOOGLE_TOKEN_URL,
                "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
                "client_secret": client_secret.strip(),
                "redirect_uris": ["http://localhost", "http://127.0.0.1"],
            }
        }
        source_used = "client_id_and_secret"
    elif credentials_path:
        src = Path(credentials_path).expanduser().resolve()
        if not src.exists():
            raise FileNotFoundError(f"Credentials file not found: {src}")
        parsed = _parse_oauth_json_file(src)
        if parsed is None:
            raise ValueError(f"File {src} is not a valid Google OAuth client JSON.")
        saved_payload = parsed
        source_used = str(src)
    elif import_from_downloads:
        found = find_downloaded_oauth_json(downloads_dir)
        if found is not None:
            saved_payload = _parse_oauth_json_file(found)
            source_used = str(found)

    proj_qs = f"?project={urllib.parse.quote(active_project)}" if active_project else ""
    console_urls = {
        "enable_chat_api": f"https://console.cloud.google.com/apis/library/chat.googleapis.com{proj_qs}",
        "oauth_consent_screen": f"https://console.cloud.google.com/apis/credentials/consent{proj_qs}",
        "create_oauth_client": f"https://console.cloud.google.com/apis/credentials/oauthclient{proj_qs}",
    }

    if saved_payload is not None:
        _atomic_write_json(store.shared_oauth_client_file, saved_payload)
        block = saved_payload.get("installed") or saved_payload.get("web") or saved_payload
        cid = str(block.get("client_id", ""))
        pid = str(block.get("project_id", active_project))
        out: dict[str, Any] = {
            "status": "oauth_client_ready",
            "source": source_used,
            "saved_path": str(store.shared_oauth_client_file),
            "project_id": pid,
            "client_id_masked": _mask_client_id(cid),
            "gcloud": gcloud_result,
        }
        if sync_antigravity_auth_json:
            try:
                out["antigravity_auth_json"] = write_antigravity_oauth_auth_json(
                    saved_payload,
                    plugin_dir=antigravity_plugin_dir,
                )
            except Exception as exc:
                out["antigravity_auth_json"] = {"status": "error", "error": str(exc)}
        if connect_immediately:
            out["connection"] = oauth_login_loopback(
                store,
                credentials_path=store.shared_oauth_client_file,
                alias=alias,
                make_default=make_default,
                timeout_seconds=timeout_seconds,
                browser=browser,
            )
        return out

    if open_console:
        open_url_in_browser(console_urls["enable_chat_api"], browser=browser, state_dir=store.state_dir)
        open_url_in_browser(console_urls["create_oauth_client"], browser=browser, state_dir=store.state_dir)

    return {
        "status": "needs_oauth_client",
        "has_shared_oauth_client": store.shared_oauth_client_file.exists(),
        "shared_oauth_client_path": str(store.shared_oauth_client_file),
        "gcloud_installed": bool(gcloud_bin),
        "gcloud": gcloud_result,
        "console_urls": console_urls,
        "opened_in_browser": bool(open_console),
        "next_steps": [
            "1. Enable Google Chat API (open `enable_chat_api` or pass `enable_api_with_gcloud=True`).",
            "2. Configure OAuth Consent Screen if not yet set up (`oauth_consent_screen`), adding your email as a test user (or Internal for Workspace).",
            "3. Open `create_oauth_client`, choose Application type = 'Desktop app', create it, and click 'Download JSON' (or copy Client ID + Client Secret).",
            "4. Call `setup_oauth(import_from_downloads=True, connect_immediately=True)` — OR pass `client_id` & `client_secret` directly to `setup_oauth(...)`.",
        ],
    }


def oauth_login_loopback(
    store: AccountStore,
    *,
    credentials_path: str | Path | None = None,
    alias: str | None = None,
    scopes: list[str] | None = None,
    port: int = 0,
    timeout_seconds: int = 180,
    make_default: bool = False,
    browser: str | None = None,
) -> dict[str, Any]:
    """Run an OAuth 2.0 loopback browser flow with PKCE and store credentials privately."""
    chosen_browser = resolve_browser_choice(browser, state_dir=store.state_dir, require_chromium=False)
    if credentials_path:
        src_cred = Path(credentials_path).expanduser().resolve()
    elif store.shared_oauth_client_file.exists():
        src_cred = store.shared_oauth_client_file
    else:
        raise FileNotFoundError(
            "No OAuth credentials file provided and no shared client found at "
            f"{store.shared_oauth_client_file}. Run `setup_oauth(open_console=True)` first, "
            "or use `connect_account(mode='web')` for zero-GCP login."
        )
    if not src_cred.exists():
        raise FileNotFoundError(f"OAuth credentials file not found: {src_cred}")
    cfg = _load_oauth_client_config(src_cred)
    # Persist a shared copy so future Workspace accounts don't need to re-pass credentials_path
    if src_cred != store.shared_oauth_client_file:
        try:
            raw_cred = json.loads(src_cred.read_text(encoding="utf-8"))
            _atomic_write_json(store.shared_oauth_client_file, raw_cred)
        except Exception:
            pass
    use_scopes = list(scopes or DEFAULT_OAUTH_SCOPES)

    state_token = secrets.token_urlsafe(24)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = _b64url(hashlib.sha256(code_verifier.encode("ascii")).digest())

    result: dict[str, Any] = {}
    done = threading.Event()

    class _CallbackHandler(http.server.BaseHTTPRequestHandler):
        def send_response(self, code: int, message: str | None = None) -> None:
            self._rsh_nosniff_sent = False
            super().send_response(code, message)

        def send_header(self, keyword: str, value: str) -> None:
            if str(keyword or "").strip().lower() == "x-content-type-options":
                self._rsh_nosniff_sent = True
            super().send_header(keyword, value)

        def end_headers(self) -> None:
            if not getattr(self, "_rsh_nosniff_sent", False):
                self._rsh_nosniff_sent = True
                self.send_header("X-Content-Type-Options", "nosniff")
            super().end_headers()

        def do_OPTIONS(self) -> None:  # noqa: N802
            from .lan_share import enforce_handler_http_security

            path = urllib.parse.urlsplit(self.path).path
            enforce_handler_http_security(
                self,
                "OPTIONS",
                path,
                local_hostname="roshi.gchat.local",
                allow_trusted_web_origins=False,
            )

        def do_GET(self) -> None:  # noqa: N802
            from .lan_share import enforce_handler_http_security

            parsed = urllib.parse.urlsplit(self.path)
            if not enforce_handler_http_security(
                self,
                "GET",
                parsed.path,
                local_hostname="roshi.gchat.local",
                allow_trusted_web_origins=False,
            ):
                return
            qs = urllib.parse.parse_qs(parsed.query)
            if qs.get("state", [""])[0] != state_token:
                self.send_response(400)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(b"Invalid OAuth state parameter.")
                return
            if "error" in qs:
                result["error"] = qs["error"][0]
            elif "code" in qs:
                result["code"] = qs["code"][0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(
                b"<html><body style='font-family:sans-serif;background:#060a12;color:#f3f6fb;padding:40px;'>"
                b"<h2>Roshi's Google Chat MCP Connected</h2>"
                b"<p>You may close this tab and return to your AI assistant.</p></body></html>"
            )
            done.set()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    httpd = http.server.HTTPServer(("127.0.0.1", int(port)), _CallbackHandler)
    actual_port = httpd.server_address[1]
    redirect_uri = f"http://127.0.0.1:{actual_port}/callback"

    server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    server_thread.start()
    try:
        auth_params = {
            "client_id": cfg["client_id"],
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(use_scopes),
            "access_type": "offline",
            "prompt": "consent",
            "state": state_token,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        auth_url = f"{GOOGLE_AUTH_URL}?{urllib.parse.urlencode(auth_params)}"
        open_url_in_browser(auth_url, browser=chosen_browser["id"], state_dir=store.state_dir)

        if not done.wait(timeout=max(15, int(timeout_seconds))):
            raise TimeoutError(
                f"OAuth sign-in did not complete within {timeout_seconds}s. Open URL manually: {auth_url}"
            )
        if result.get("error"):
            raise PermissionError(f"Google OAuth authorization declined: {result['error']}")
        code = result.get("code")
        if not code:
            raise PermissionError("OAuth callback did not include an authorization code.")
    finally:
        httpd.shutdown()
        httpd.server_close()

    token_payload = {
        "client_id": cfg["client_id"],
        "client_secret": cfg["client_secret"],
        "code": code,
        "code_verifier": code_verifier,
        "grant_type": "authorization_code",
        "redirect_uri": redirect_uri,
    }
    with httpx.Client(timeout=30.0) as client:
        resp = client.post(cfg["token_uri"], data=token_payload)
        resp.raise_for_status()
        tok = resp.json()

    access_token = str(tok.get("access_token", ""))
    expires_in = int(tok.get("expires_in", 3600) or 3600)
    tok["expires_at"] = int(time.time()) + expires_in - 60
    tok["token_uri"] = cfg["token_uri"]

    email = _fetch_userinfo_email(access_token)
    final_alias = slugify_account(alias or email or "workspace")
    acct_dir = store.accounts_dir / final_alias
    acct_dir.mkdir(parents=True, exist_ok=True)
    saved_cred = acct_dir / "credentials.json"
    shutil.copy2(src_cred, saved_cred)
    if os.name != "nt":
        try:
            os.chmod(saved_cred, 0o600)
        except OSError:
            pass

    profile = AccountProfile(
        alias=final_alias,
        mode="oauth",
        email=email,
        scopes=use_scopes,
        credentials_file=str(saved_cred),
        token_file=str(acct_dir / "token.json"),
        last_verified_at=_now_iso(),
        extra={"browser": chosen_browser["id"]},
    )
    profile = store.upsert_account(profile, make_default=make_default)
    store.save_token(profile, tok)
    return {
        "status": "connected",
        "mode": "oauth",
        "browser": chosen_browser["id"],
        "browser_name": chosen_browser["name"],
        "account": profile.safe_dict(),
    }


def connect_service_account(
    store: AccountStore,
    *,
    service_account_path: str | Path,
    alias: str | None = None,
    subject: str = "",
    scopes: list[str] | None = None,
    make_default: bool = False,
) -> dict[str, Any]:
    """Register a Google Service Account / Chat App JSON key for REST API v1."""
    src = Path(service_account_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"Service account JSON not found: {src}")
    data = json.loads(src.read_text(encoding="utf-8"))
    if not data.get("client_email") or not data.get("private_key"):
        raise ValueError("Invalid service account JSON: missing 'client_email' or 'private_key'.")

    email = subject.strip() or str(data["client_email"])
    use_scopes = list(scopes or (DEFAULT_OAUTH_SCOPES if subject.strip() else DEFAULT_BOT_SCOPES))
    final_alias = slugify_account(alias or email)
    acct_dir = store.accounts_dir / final_alias
    acct_dir.mkdir(parents=True, exist_ok=True)
    dst = acct_dir / "service_account.json"
    shutil.copy2(src, dst)
    if os.name != "nt":
        try:
            os.chmod(dst, 0o600)
        except OSError:
            pass

    profile = AccountProfile(
        alias=final_alias,
        mode="service_account",
        email=email,
        subject=subject.strip(),
        scopes=use_scopes,
        credentials_file=str(dst),
        token_file=str(acct_dir / "token.json"),
        last_verified_at=_now_iso(),
    )
    profile = store.upsert_account(profile, make_default=make_default)
    return {"status": "connected", "mode": "service_account", "account": profile.safe_dict()}


def get_valid_bearer_token(store: AccountStore, profile: AccountProfile) -> str:
    """Return a valid OAuth 2.0 Bearer access token, refreshing automatically when needed."""
    if profile.mode == "env":
        env_tok = get_env_access_token()
        if env_tok:
            return env_tok
        raise PermissionError(
            "Environment Bearer token (GCHAT_ACCESS_TOKEN / GCLI_ACCESS_TOKEN) is not set."
        )

    tok = store.load_token(profile)
    now = int(time.time())
    if tok.get("access_token") and int(tok.get("expires_at", 0) or 0) > now + 30:
        return str(tok["access_token"])

    if profile.mode == "service_account":
        return _mint_service_account_token(store, profile)

    if profile.mode == "oauth":
        refresh_token = str(tok.get("refresh_token", "")).strip()
        if not refresh_token:
            raise PermissionError(
                f"OAuth token for account {profile.alias!r} expired and has no refresh_token. "
                "Re-run `connect_account(..., mode='oauth')`."
            )
        cfg = _load_oauth_client_config(Path(profile.credentials_file))
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(
                cfg["token_uri"],
                data={
                    "client_id": cfg["client_id"],
                    "client_secret": cfg["client_secret"],
                    "refresh_token": refresh_token,
                    "grant_type": "refresh_token",
                },
            )
            resp.raise_for_status()
            refreshed = resp.json()
        tok["access_token"] = refreshed["access_token"]
        tok["expires_at"] = now + int(refreshed.get("expires_in", 3600) or 3600) - 60
        if refreshed.get("refresh_token"):
            tok["refresh_token"] = refreshed["refresh_token"]
        store.save_token(profile, tok)
        return str(tok["access_token"])

    raise ValueError(f"Account {profile.alias!r} is in mode {profile.mode!r}, which does not use Bearer tokens.")


def _mint_service_account_token(store: AccountStore, profile: AccountProfile) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    sa = json.loads(Path(profile.credentials_file).read_text(encoding="utf-8"))
    now = int(time.time())
    token_uri = str(sa.get("token_uri") or GOOGLE_TOKEN_URL)
    header = {"alg": "RS256", "typ": "JWT"}
    if sa.get("private_key_id"):
        header["kid"] = sa["private_key_id"]
    claims: dict[str, Any] = {
        "iss": sa["client_email"],
        "scope": " ".join(profile.scopes or DEFAULT_BOT_SCOPES),
        "aud": token_uri,
        "iat": now,
        "exp": now + 3600,
    }
    if profile.subject:
        claims["sub"] = profile.subject

    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
    ).encode("ascii")
    private_key = serialization.load_pem_private_key(
        sa["private_key"].encode("utf-8"), password=None
    )
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    assertion = f"{signing_input.decode('ascii')}.{_b64url(signature)}"

    with httpx.Client(timeout=20.0) as client:
        resp = client.post(
            token_uri,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            },
        )
        resp.raise_for_status()
        tok = resp.json()

    tok["expires_at"] = now + int(tok.get("expires_in", 3600) or 3600) - 60
    store.save_token(profile, tok)
    return str(tok["access_token"])


def _poll_google_chat_session(
    context: Any,
    page: Any,
    *,
    headless: bool,
    timeout_seconds: int,
) -> tuple[list[dict[str, Any]], str]:
    """Wait until `page` reaches authenticated Google Chat and return `(cookies, detected_email)`."""
    captured_cookies: list[dict[str, Any]] = []
    detected_email = ""
    start_ts = time.time()
    deadline = start_ts + max(12, int(timeout_seconds))
    while time.time() < deadline:
        cur_url = page.url or ""
        cookies = context.cookies(
            [
                "https://chat.google.com",
                "https://mail.google.com",
                "https://google.com",
                "https://accounts.google.com",
            ]
        )
        cmap = {c["name"]: c["value"] for c in cookies if c.get("name")}
        if (
            ("chat.google.com" in cur_url or "mail.google.com/chat" in cur_url)
            and "accounts.google.com" not in cur_url
            and any(k in cmap for k in SAPISID_COOKIE_NAMES)
        ):
            # Give the SPA a short beat so account avatar & email aria-label finish rendering
            try:
                page.wait_for_timeout(1200)
            except Exception:
                pass
            try:
                email_guess = page.evaluate(
                    """() => {
                        const btn = document.querySelector('a[aria-label*="@"], button[aria-label*="@"]');
                        if (btn) {
                            const m = (btn.getAttribute('aria-label') || '').match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}/);
                            if (m) return m[0];
                        }
                        return '';
                    }"""
                )
                if isinstance(email_guess, str) and email_guess:
                    detected_email = email_guess
            except Exception:
                pass
            # Re-read cookies after settle so all chat.google.com cookies are captured
            captured_cookies = context.cookies(
                [
                    "https://chat.google.com",
                    "https://mail.google.com",
                    "https://google.com",
                    "https://accounts.google.com",
                ]
            )
            break
        if headless and "accounts.google.com" in cur_url and (time.time() - start_ts) >= 12:
            break
        page.wait_for_timeout(1500)
    return captured_cookies, detected_email


def browser_login_web_session(
    store: AccountStore,
    *,
    alias: str | None = None,
    authuser: int = 0,
    headless: bool = False,
    timeout_seconds: int = 180,
    make_default: bool = False,
    browser: str | None = None,
    use_live_browser: bool | None = None,
    profile_directory: str | None = None,
) -> dict[str, Any]:
    """Connect to chat.google.com (works on personal Gmail & Workspace).

    When `headless=False` and `use_live_browser` is True or None (auto), first checks whether
    the chosen browser has an active user-consented remote debugging session
    (`chrome://inspect/#remote-debugging` -> `DevToolsActivePort`). When active, opens
    `chat.google.com` as a tab directly inside the user's running browser window with their
    loaded profile (zero password re-typing!), captures the authenticated session cookies into
    the encrypted local vault, closes only that temporary tab, and detaches cleanly.

    Falls back to a clean zero-flag dedicated per-account browser profile when live attach is
    not enabled or `use_live_browser=False`, and uses the per-account profile for `headless=True`
    silent refreshes.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is not installed. Install with `pip install playwright`."
        ) from exc

    existing_profile: AccountProfile | None = None
    if alias:
        try:
            cand = store.get_account(alias)
            if cand.mode == "web":
                existing_profile = cand
        except LookupError:
            existing_profile = None

    saved_acct_browser = (
        str(existing_profile.extra.get("browser") or "").strip()
        if (existing_profile and isinstance(existing_profile.extra, dict))
        else ""
    )
    chosen_browser = resolve_browser_choice(
        browser or saved_acct_browser or None,
        state_dir=store.state_dir,
        require_chromium=True,
    )
    channel = chosen_browser.get("playwright_channel")
    browser_path = chosen_browser.get("executable_path")
    slug = existing_profile.alias if existing_profile else slugify_account(alias or f"web_{authuser}")
    acct_dir = store.accounts_dir / slug
    profile_dir = (
        Path(existing_profile.profile_dir)
        if (existing_profile and existing_profile.profile_dir)
        else (acct_dir / "browser_profile")
    )
    profile_dir.mkdir(parents=True, exist_ok=True)

    target_url = f"{CHAT_WEB_ORIGIN}/u/{int(authuser)}/"
    captured_cookies: list[dict[str, Any]] = []
    detected_email = ""
    auth_source = "isolated_profile"
    bridge_session_meta: dict[str, Any] | None = None

    bid_str = str(chosen_browser.get("id") or "")
    existing_auth_source = (
        str(existing_profile.extra.get("auth_source") or "").strip()
        if (existing_profile and isinstance(existing_profile.extra, dict))
        else ""
    )
    saved_chrome_prof = (
        str(existing_profile.extra.get("chrome_profile_directory") or "").strip()
        if (existing_profile and isinstance(existing_profile.extra, dict))
        else ""
    )
    acct_hint = resolve_account_hint(existing_profile, fallback=alias) or ""
    target_chrome_prof = profile_directory or saved_chrome_prof or None

    # Primary zero-prompt path: TWiN's Bridge MV3 extension (silent cookie hydration first, then live tab if sign-in needed)
    if use_live_browser is not False and existing_auth_source != "isolated_profile":
        try:
            from .twin_bridge_client import (
                TwinBridgeClient,
                TwinBridgeInstalledButUnavailableError,
                TwinBridgeUnavailableError,
                build_httpx_cookies,
                ensure_twin_bridge_session,
            )

            tb_sess = ensure_twin_bridge_session(
                target_url,
                browser_id=bid_str,
                profile_directory=target_chrome_prof,
                account_hint=acct_hint or None,
                mcp_id="roshi-google-chat-mcp",
                wake_if_closed=True,
                raise_if_installed=True,
            )
            if tb_sess is not None:
                tb_client = TwinBridgeClient(
                    mcp_id="roshi-google-chat-mcp",
                    session_id=str(tb_sess.get("session_id") or ""),
                    browser_id=str(tb_sess.get("browser") or bid_str),
                    profile_directory=str(tb_sess.get("profile_directory") or target_chrome_prof or ""),
                    account_hint=acct_hint,
                )
                if tb_client.ping(timeout=2.0):
                    chat_domains = ["chat.google.com", "mail.google.com", "google.com", "accounts.google.com"]
                    silent_cookies = tb_client.get_cookies(domains=chat_domains)
                    cmap = {c["name"]: c["value"] for c in silent_cookies if c.get("name")}
                    if any(k in cmap for k in SAPISID_COOKIE_NAMES):
                        # Verify session silently without opening any visible tab
                        try:
                            jar = build_httpx_cookies(silent_cookies)
                            with httpx.Client(cookies=jar, timeout=12.0, follow_redirects=True) as hc:
                                probe = hc.get(target_url)
                                probe_url = str(probe.url)
                                if "accounts.google.com" not in probe_url and probe.status_code < 400:
                                    captured_cookies = silent_cookies
                                    auth_source = "twin_bridge"
                                    bridge_session_meta = tb_sess
                                    m_email = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", probe.text[:60000])
                                    detected_email = str(tb_sess.get("profile_email") or (m_email.group(0) if m_email else "") or "")
                        except Exception:
                            pass
                        if not captured_cookies:
                            # Check any already-open Chat tab without opening a duplicate
                            try:
                                tabs_res = tb_client.dispatch("tabs.list", {"domain": "chat.google.com"})
                                open_tabs = (tabs_res or {}).get("tabs") or []
                                if open_tabs and open_tabs[0].get("id"):
                                    em_res = tb_client.dispatch(
                                        "scripting.action",
                                        {"tabId": int(open_tabs[0]["id"]), "action": "detect_google_chat_email"},
                                    )
                                    detected_email = str(((em_res or {}).get("result") or {}).get("email") or tb_sess.get("profile_email") or "")
                                    captured_cookies = silent_cookies
                                    auth_source = "twin_bridge"
                                    bridge_session_meta = tb_sess
                            except Exception:
                                pass

                    if not captured_cookies and (not headless or existing_auth_source in ("twin_bridge", "live_browser_cdp")):
                        _ctx, tb_page, opened_new = tb_client.open_context_and_page(
                            target_url,
                            match_prefixes=["https://chat.google.com", "https://mail.google.com/chat"],
                            activate=not headless,
                            service_name="Roshi Google Chat",
                            status_text="Refreshing Google Chat session…" if headless else "Waiting for Google Chat sign-in…",
                        )
                        try:
                            poll_limit = min(int(timeout_seconds), 15) if headless else max(12, int(timeout_seconds))
                            deadline = time.time() + max(5, poll_limit)
                            while time.time() < deadline:
                                cur_u = tb_page.url or ""
                                c_list = tb_client.get_cookies(domains=chat_domains)
                                c_map = {c["name"]: c["value"] for c in c_list if c.get("name")}
                                if (
                                    ("chat.google.com" in cur_u or "mail.google.com/chat" in cur_u)
                                    and "accounts.google.com" not in cur_u
                                    and any(k in c_map for k in SAPISID_COOKIE_NAMES)
                                ):
                                    tb_page.set_indicator("Verified! Capturing session…", mode="active", service_name="Roshi Google Chat")
                                    tb_page.wait_for_timeout(1200)
                                    try:
                                        em_out = tb_page.scripting_action("detect_google_chat_email") or {}
                                        detected_email = str(em_out.get("email") or tb_sess.get("profile_email") or "")
                                    except Exception:
                                        detected_email = str(tb_sess.get("profile_email") or "")
                                    captured_cookies = tb_client.get_cookies(domains=chat_domains)
                                    auth_source = "twin_bridge"
                                    bridge_session_meta = tb_sess
                                    break
                                if headless and "accounts.google.com" in cur_u:
                                    break
                                tb_page.wait_for_timeout(1200)
                        finally:
                            tb_page.clear_indicator()
                            if opened_new:
                                tb_page.close()
        except TwinBridgeInstalledButUnavailableError:
            raise
        except TwinBridgeUnavailableError:
            captured_cookies = []
        except Exception:
            captured_cookies = []

    live_cdp = None
    allow_live_cdp = (
        use_live_browser is not False
        and existing_auth_source != "isolated_profile"
        and (
            not headless
            or existing_auth_source in ("live_browser_cdp", "twin_bridge")
            or detect_live_browser_cdp(bid_str) is not None
        )
    )
    if not captured_cookies and allow_live_cdp:
        live_cdp = detect_live_browser_cdp(bid_str)
        if live_cdp is None and (not headless or existing_auth_source in ("live_browser_cdp", "twin_bridge")):
            live_cdp = _wake_live_browser_for_cdp(
                bid_str,
                wake_url=target_url,
                state_dir=store.state_dir,
                profile_directory=target_chrome_prof,
                account_hint=acct_hint or None,
            )
        if use_live_browser is True and live_cdp is None:
            setup_guide = open_remote_debugging_setup(
                str(chosen_browser.get("id") or ""),
                state_dir=store.state_dir,
                force_open=True,
            )
            return {
                "status": "needs_remote_debugging_toggle",
                "mode": "web",
                "browser": setup_guide["browser"],
                "browser_name": setup_guide["browser_name"],
                "inspect_url": setup_guide["inspect_url"],
                "opened_in_browser": setup_guide["opened_in_browser"],
                "instructions": setup_guide["instructions"],
                "message": (
                    f"Opened {setup_guide['inspect_url']} in {setup_guide['browser_name']}. "
                    "Check 'Allow remote debugging for this browser instance', then retry sign-in "
                    "to connect directly inside your signed-in browser profile with zero password entry."
                ),
            }

    if not captured_cookies:
        from .tab_indicator import clear_agent_control_indicator, set_agent_control_indicator

        with _account_wizard_lock(acct_dir):
            saved_proxy_env: dict[str, str] = {}
            for pvar in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                if pvar in os.environ:
                    saved_proxy_env[pvar] = os.environ.pop(pvar)
            try:
                with sync_playwright() as p:
                    if live_cdp is not None:
                        bring_browser_window_to_front(bid_str, state_dir=store.state_dir)
                        try:
                            cdp_browser = p.chromium.connect_over_cdp(
                                str(live_cdp["ws_url"]),
                                timeout=60_000,
                            )
                        except Exception as exc:
                            err_low = str(exc).lower()
                            if any(tok in err_low for tok in ("403", "forbidden", "websocket", "refused", "timeout", "rejected")):
                                guide = open_remote_debugging_setup(
                                    bid_str,
                                    state_dir=store.state_dir,
                                    force_open=True,
                                )
                                raise PermissionError(
                                    f"{guide['browser_name']} rejected the live CDP attach (approval required / 403). "
                                    f"Automatically opened {guide['inspect_url']} — verify 'Allow remote debugging for this browser instance' "
                                    "is checked, then retry and click 'Allow' when prompted."
                                ) from exc
                            raise
                        page = None
                        opened_temp_tab = False
                        try:
                            context = cdp_browser.contexts[0] if cdp_browser.contexts else cdp_browser.new_context()
                            existing_pages = list(getattr(context, "pages", []) or [])
                            reusable = next(
                                (pg for pg in existing_pages if str(getattr(pg, "url", "") or "").startswith(target_url)),
                                None,
                            )
                            if reusable is not None:
                                page = reusable
                            else:
                                page = context.new_page()
                                opened_temp_tab = True
                            if not headless:
                                try:
                                    page.bring_to_front()
                                except Exception:
                                    pass
                            if opened_temp_tab or not str(getattr(page, "url", "") or "").startswith(target_url):
                                page.goto(target_url, wait_until="domcontentloaded", timeout=35_000)
                            set_agent_control_indicator(
                                page,
                                "Refreshing Google Chat session…" if headless else "Waiting for Google Chat sign-in…",
                                mode="active",
                            )
                            captured_cookies, detected_email = _poll_google_chat_session(
                                context,
                                page,
                                headless=bool(headless),
                                timeout_seconds=timeout_seconds,
                            )
                            auth_source = "live_browser_cdp"
                        finally:
                            if page is not None:
                                try:
                                    clear_agent_control_indicator(page)
                                except Exception:
                                    pass
                            if page is not None and opened_temp_tab:
                                try:
                                    other_pages = [
                                        pg for pg in (getattr(context, "pages", []) or [])
                                        if pg is not page and str(getattr(pg, "url", "") or "") != "about:blank"
                                    ]
                                    if other_pages or not getattr(context, "pages", None):
                                        page.close()
                                    else:
                                        page.goto("https://roshi.chat.local/", wait_until="domcontentloaded", timeout=10_000)
                                except Exception:
                                    pass
                            try:
                                cdp_browser.close()
                            except Exception:
                                pass
                    else:
                        launch_kwargs: dict[str, Any] = {
                            "user_data_dir": str(profile_dir),
                            "headless": bool(headless),
                            "ignore_default_args": ["--enable-automation", "--no-sandbox"],
                        }
                        if channel:
                            launch_kwargs["channel"] = channel
                        elif browser_path and Path(browser_path).is_file():
                            launch_kwargs["executable_path"] = browser_path
                        try:
                            context = p.chromium.launch_persistent_context(**launch_kwargs)
                        except Exception:
                            launch_kwargs.pop("channel", None)
                            launch_kwargs.pop("executable_path", None)
                            context = p.chromium.launch_persistent_context(**launch_kwargs)

                        try:
                            page = context.pages[0] if context.pages else context.new_page()
                            page.goto(target_url, wait_until="domcontentloaded", timeout=35_000)
                            captured_cookies, detected_email = _poll_google_chat_session(
                                context,
                                page,
                                headless=bool(headless),
                                timeout_seconds=timeout_seconds,
                            )
                        finally:
                            context.close()
            finally:
                os.environ.update(saved_proxy_env)

    if not captured_cookies:
        mode_note = "headless refresh" if headless else "interactive sign-in"
        if headless:
            notify_reauth_required(slug, reason="headless_refresh_expired")
        raise TimeoutError(
            f"Google Chat web {mode_note} did not yield an authenticated session within {timeout_seconds}s. "
            f"Open https://roshi.chat.local/setup?reason=reauth&account={slug} or call "
            f"`connect_account(alias={slug!r}, mode='web', headless=False)` to sign in."
        )

    final_alias = existing_profile.alias if existing_profile else slugify_account(alias or detected_email or slug)
    final_email = detected_email or (existing_profile.email if existing_profile else "")
    final_cookies_file = (
        existing_profile.cookies_file
        if (existing_profile and existing_profile.cookies_file)
        else str(store.accounts_dir / final_alias / "cookies.json")
    )
    merged_extra = dict(existing_profile.extra) if (existing_profile and isinstance(existing_profile.extra, dict)) else {}
    merged_extra["browser"] = chosen_browser["id"]
    merged_extra["auth_source"] = auth_source
    if bridge_session_meta and bridge_session_meta.get("profile_directory"):
        merged_extra["chrome_profile_directory"] = str(bridge_session_meta["profile_directory"])
    elif target_chrome_prof:
        merged_extra["chrome_profile_directory"] = str(target_chrome_prof)
    elif auth_source == "live_browser_cdp" and final_email:
        try:
            from .browser_profiles import resolve_profile_for_account

            resolved_prof = resolve_profile_for_account(
                account_hint=final_email,
                browser_id=bid_str,
                mcp_id="roshi-google-chat-mcp",
            )
            if resolved_prof.get("profile_directory"):
                merged_extra["chrome_profile_directory"] = str(resolved_prof["profile_directory"])
        except Exception:
            pass
    profile = AccountProfile(
        alias=final_alias,
        mode="web",
        email=final_email,
        authuser=int(authuser),
        profile_dir=str(profile_dir),
        cookies_file=final_cookies_file,
        last_verified_at=_now_iso(),
        last_sync_at=existing_profile.last_sync_at if existing_profile else "",
        labels=list(existing_profile.labels) if existing_profile else [],
        extra=merged_extra,
    )
    profile = store.upsert_account(
        profile,
        make_default=bool(make_default or (existing_profile.is_default if existing_profile else False)),
    )
    store.save_cookies(profile, captured_cookies)

    return {
        "status": "refreshed" if headless else "connected",
        "mode": "web",
        "headless": bool(headless),
        "auth_source": auth_source,
        "browser": chosen_browser["id"],
        "browser_name": chosen_browser["name"],
        "browser_channel": channel or chosen_browser["id"] or "playwright-chromium",
        "browser_path": browser_path or "",
        "account": profile.safe_dict(),
    }


def refresh_web_session(
    store: AccountStore,
    account: str | AccountProfile | None = None,
    *,
    timeout_seconds: int = 45,
    browser: str | None = None,
) -> dict[str, Any]:
    """Silently refresh a `mode='web'` account's cookies via headless Chromium using its existing profile."""
    profile = account if isinstance(account, AccountProfile) else store.get_account(account)
    if profile.mode != "web":
        raise ValueError(
            f"Account {profile.alias!r} is in mode {profile.mode!r}; `refresh_web_session` only applies to mode='web'."
        )
    kwargs: dict[str, Any] = {
        "alias": profile.alias,
        "authuser": int(profile.authuser),
        "headless": True,
        "timeout_seconds": timeout_seconds,
        "make_default": bool(profile.is_default),
    }
    if browser:
        kwargs["browser"] = browser
    res = browser_login_web_session(store, **kwargs)
    return {
        **res,
        "status": "refreshed",
        "headless": True,
    }


def build_scoped_cookie_jar(cookies: list[dict[str, Any]]) -> httpx.Cookies:
    """Build an `httpx.Cookies` jar preserving exact domain and path scoping across Google subdomains."""
    jar = httpx.Cookies()
    for c in cookies:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()
        value = c.get("value")
        if not name or value is None:
            continue
        domain = str(c.get("domain") or ".google.com").strip()
        path = str(c.get("path") or "/").strip() or "/"
        jar.set(name, str(value), domain=domain, path=path)
    return jar


@contextlib.contextmanager
def _account_wizard_lock(acct_dir: Path, *, stale_seconds: float = 300.0) -> Iterator[None]:
    """Cross-process per-account `.wizard.lock` preventing concurrent Chromium profile collisions."""
    acct_dir.mkdir(parents=True, exist_ok=True)
    lock_path = acct_dir / ".wizard.lock"
    acquired = False
    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, f"{os.getpid()} {int(time.time())}\n".encode("ascii"))
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                age = time.time() - lock_path.stat().st_mtime
                if age > stale_seconds:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            time.sleep(0.25)
    if not acquired:
        raise RuntimeError(
            f"Another sign-in or refresh is already running for {acct_dir.name!r} ({lock_path})."
        )
    try:
        yield
    finally:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def probe_google_chat_reachability(*, timeout: float = 5.0) -> dict[str, Any]:
    """Verify Google Chat is reachable before flagging expired credentials (avoids offline false alarms)."""
    url = f"{CHAT_WEB_ORIGIN}/"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as c:
            resp = c.head(url)
            return {
                "reachable": True,
                "status_code": resp.status_code,
                "url": url,
            }
    except Exception as exc:
        return {
            "reachable": False,
            "error": str(exc)[:200],
            "url": url,
        }


def notify_reauth_required(
    account: str,
    *,
    reason: str = "session_expired",
    check_reachability: bool = True,
) -> dict[str, Any]:
    """Reachability-gated re-auth alert: notifies Agent Board ONLY when Google Chat is online."""
    setup_url = f"https://roshi.chat.local/setup?reason=reauth&account={urllib.parse.quote(account)}"
    if check_reachability:
        probe = probe_google_chat_reachability()
        if not probe.get("reachable"):
            return {
                "notified": False,
                "skipped_reason": "google_chat_unreachable",
                "reachability": probe,
                "setup_url": setup_url,
            }

    payload = {
        "scope": "channel",
        "channel_name": "announcements",
        "topic": "gchat.auth.reauth_required",
        "priority": "high",
        "subject": f"[Google Chat] Re-authentication needed ({account})",
        "body": (
            f"Google Chat session or OAuth token for account '{account}' needs re-authentication "
            f"({reason}) while chat.google.com is online and reachable. "
            f"Open Account Access Setup: {setup_url}"
        ),
    }
    board_urls = ("https://roshi.board.local/api/v1/messages", "http://127.0.0.1:8785/api/v1/messages")
    for burl in board_urls:
        try:
            with httpx.Client(timeout=2.5, verify=False) as c:
                r = c.post(burl, json=payload)
                if r.status_code < 400:
                    return {"notified": True, "board_url": burl, "setup_url": setup_url}
        except Exception:
            continue
    return {"notified": False, "skipped_reason": "agent_board_offline", "setup_url": setup_url}


def auth_security_summary(state_dir: Path | str | None = None) -> dict[str, Any]:
    """Safe summary of active encryption, OAuth client readiness, preferred browser, & setup URL."""
    sdir = _resolve_prefs_state_dir(state_dir)
    return {
        "crypto_backend": active_crypto_backend(),
        "setup_url": "https://roshi.chat.local/setup",
        "heartbeat_mode": "on_demand_reachability_gated",
        "preferred_browser": get_preferred_browser(sdir),
        "has_shared_oauth_client": (sdir / "oauth_client.json").is_file(),
    }
