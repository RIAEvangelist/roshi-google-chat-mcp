"""Local-Only / Intranet (LAN) Hosting, Sanctuary Status Dashboard & Streamable HTTP MCP helper.

Default behavior:
  - Strictly `local_only` (bound to 127.0.0.1); stdio MCP operation is 100% unchanged.
  - Opt-in `intranet` (LAN) mode binds 0.0.0.0, auto-generates a `rsh_...` Bearer token stored
    privately in `<state_dir>/hosting.json` (0600 on POSIX), enforces Bearer auth on all
    non-loopback API requests, and restricts `reveal_token` strictly to loopback clients.
  - Self-registers exposure, port, bind_host, and canonical `https://roshi.chat.local/` hostname
    with `roshi-server-manager-mcp` (`https://roshi.servers.local/`) whenever started or toggled.
  - Zero new external dependencies (uses Python stdlib `http.server.ThreadingHTTPServer`).
"""

from __future__ import annotations

import datetime as dt
import hmac
import html
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping

from . import __version__
from .auth import (
    AccountStore,
    auth_security_summary,
    bring_browser_window_to_front,
    browser_login_web_session,
    detect_installed_browsers,
    get_preferred_browser,
    get_valid_bearer_token,
    oauth_login_loopback,
    open_remote_debugging_setup,
    probe_google_chat_reachability,
    refresh_web_session,
    resolve_browser_choice,
    set_preferred_browser,
    setup_oauth_client,
    slugify_account,
)
from .browser_bridge import PersistentCDPBridge
from .desktop_app import (
    APP_NAME,
    SERVICE_WORKER_JS,
    build_manifest_json,
    dismiss_app_install_prompt,
    find_installed_pwa_or_app,
    get_desktop_session_info,
    install_local_desktop_app,
    open_dashboard_window,
    render_app_install_widget,
)
from .roshi_ecosystem import SERVER_MANAGER_URL, register_async, register_with_server_manager

SERVICE_ID = "roshi-google-chat-mcp"
SERVICE_NAME = "Roshi's Google Chat MCP"
SERVICE_TAGLINE = "The Buddha of Automated Communication"
SERVICE_BLURB = (
    "Read, search, thread, vault, watch, redact, and send across Google Chat with SHA-256 FTS5 archive."
)
LOCAL_HOSTNAME = "roshi.chat.local"
CANONICAL_URL = f"https://{LOCAL_HOSTNAME}/"
HEALTH_URL = f"https://{LOCAL_HOSTNAME}/api/v1/health"
DEFAULT_PORT = 8788
DEFAULT_MCP_HTTP_PORT = 8888
STATE_DIR_ENV = "ROSHI_GCHAT_STATE_DIR"
DEFAULT_STATE_DIR_NAME = ".roshi-google-chat-mcp"
CLI_PROG = "roshi-gchat-cli"
PACKAGE_NAME = "gchat_mcp"

VALID_MODES = ("local_only", "intranet")
_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ALLOWED_ASSET_FILES = {
    "logo.png",
    "mokugyo.png",
    "mokugyo-mallet.png",
    "roshi-google-chat-mcp-header.png",
}
_ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def resolve_state_dir(state_dir: Path | str | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir).expanduser()
    env_dir = (os.environ.get(STATE_DIR_ENV) or "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / DEFAULT_STATE_DIR_NAME


def generate_bearer_token() -> str:
    return f"rsh_{secrets.token_urlsafe(24)}"


def mask_token(token: str | None) -> str:
    raw = (token or "").strip()
    if not raw:
        return ""
    if len(raw) >= 10:
        return f"{raw[:4]}...{raw[-4:]}"
    return "rsh_..."


def is_rfc1918_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    if not isinstance(addr, ipaddress.IPv4Address):
        return False
    return any(addr in net for net in _RFC1918_NETWORKS)


def detect_lan_ipv4_addresses() -> list[str]:
    """Detect local private RFC 1918 IPv4 addresses cleanly without sending network packets."""
    found: list[str] = []

    def _add(candidate: str) -> None:
        c = (candidate or "").strip()
        if c and is_rfc1918_ipv4(c) and c not in found:
            found.append(c)

    # Primary outbound interface route probe (UDP connect sends zero packets)
    for target in (("10.255.255.255", 1), ("192.168.1.1", 80), ("8.8.8.8", 80)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.15)
            sock.connect(target)
            _add(sock.getsockname()[0])
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    # Hostname address enumeration
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            if info and len(info) >= 5 and info[4]:
                _add(str(info[4][0]))
    except OSError:
        pass

    try:
        _, _, ips = socket.gethostbyname_ex(socket.gethostname())
        for ip in ips:
            _add(ip)
    except OSError:
        pass

    return found


def is_loopback_ip(ip: str | None) -> bool:
    raw = (ip or "").strip()
    if not raw:
        return False
    if raw.startswith("[") and "]" in raw:
        raw = raw[1 : raw.index("]")]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def is_request_loopback(client_ip: str, headers: Mapping[str, str] | None = None) -> bool:
    """Return True only if both direct peer IP and any forwarded client headers are loopback."""
    if not is_loopback_ip(client_ip):
        return False
    if headers is None:
        return True

    xff = (headers.get("X-Forwarded-For") or headers.get("x-forwarded-for") or "").strip()
    if xff:
        for part in xff.split(","):
            hop = part.strip()
            if hop and not is_loopback_ip(hop):
                return False

    x_real = (headers.get("X-Real-IP") or headers.get("x-real-ip") or "").strip()
    if x_real and not is_loopback_ip(x_real):
        return False

    return True


def _extract_bearer_token(headers: Mapping[str, str] | None) -> str:
    if not headers:
        return ""
    auth = (headers.get("Authorization") or headers.get("authorization") or "").strip()
    if len(auth) > 7 and auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return ""


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    from .config_store import atomic_write_json

    atomic_write_json(path, payload, indent=2, ensure_ascii=False, mode=0o600)


@dataclass
class HostingConfig:
    mode: str = "local_only"
    port: int = DEFAULT_PORT
    mcp_http_port: int = DEFAULT_MCP_HTTP_PORT
    require_auth: bool = True
    bearer_token: str = ""
    updated_at: str = ""

    @property
    def bind_host(self) -> str:
        return "0.0.0.0" if self.mode == "intranet" else "127.0.0.1"

    def to_storage_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode if self.mode in VALID_MODES else "local_only",
            "port": int(self.port),
            "mcp_http_port": int(self.mcp_http_port),
            "require_auth": bool(self.require_auth),
            "bearer_token": str(self.bearer_token or ""),
            "updated_at": self.updated_at or _now_iso(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> HostingConfig:
        raw = dict(data or {})
        mode = str(raw.get("mode") or "local_only").strip().lower()
        if mode not in VALID_MODES:
            mode = "local_only"
        try:
            port = int(raw.get("port") if raw.get("port") is not None else DEFAULT_PORT)
        except (TypeError, ValueError):
            port = DEFAULT_PORT
        if port < 0 or port > 65535:
            port = DEFAULT_PORT
        try:
            mcp_http_port = int(
                raw.get("mcp_http_port") if raw.get("mcp_http_port") is not None else DEFAULT_MCP_HTTP_PORT
            )
        except (TypeError, ValueError):
            mcp_http_port = DEFAULT_MCP_HTTP_PORT
        if mcp_http_port <= 0 or mcp_http_port > 65535:
            mcp_http_port = DEFAULT_MCP_HTTP_PORT
        require_auth = bool(raw.get("require_auth", True))
        bearer_token = str(raw.get("bearer_token") or "").strip()
        updated_at = str(raw.get("updated_at") or "").strip()
        return cls(
            mode=mode,
            port=port,
            mcp_http_port=mcp_http_port,
            require_auth=require_auth,
            bearer_token=bearer_token,
            updated_at=updated_at,
        )


def _default_service_metadata(
    *,
    state_dir: Path | str | None = None,
    vault_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Collect safe service metadata without ever touching secrets, tokens, or message bodies."""
    try:
        from .policy import PrivacyPolicy
        from .vault import ChatVault
        from .watcher import ChatWatchEngine

        resolved_dir = resolve_state_dir(state_dir)
        policy = PrivacyPolicy(path=resolved_dir / "privacy_policy.json")
        store = AccountStore(state_dir=resolved_dir)
        accounts = store.list_accounts()
        webhooks = store.list_webhooks()
        vault = ChatVault(vault_dir=vault_dir, policy=policy)
        vstats = vault.stats()
        watcher = ChatWatchEngine(client=None, vault=vault, policy=policy, state_dir=resolved_dir)  # type: ignore[arg-type]
        return {
            "accounts_count": len(accounts),
            "default_account": store.get_default_alias(),
            "webhooks_count": len(webhooks),
            "vault_spaces_count": int(vstats.get("spaces", 0)),
            "vault_messages_count": int(vstats.get("messages", 0)),
            "privacy_locked": bool(policy.locked),
            "redaction_enabled": bool(policy.redaction_enabled),
            "watch_rules_count": len(watcher.list_rules()),
        }
    except Exception:
        return {
            "accounts_count": 0,
            "default_account": None,
            "webhooks_count": 0,
            "vault_spaces_count": 0,
            "vault_messages_count": 0,
            "privacy_locked": False,
            "redaction_enabled": True,
            "watch_rules_count": 0,
        }


_SECRET_SCRUB_RE = re.compile(
    r"(?:ya29\.[A-Za-z0-9._-]+|GOCSPX-[A-Za-z0-9._-]+|rsh_[A-Za-z0-9._-]+|"
    r"(?:SAPISID|__Secure-[13]PAPISID|SID|HSID|SSID|OSID|key|token|secret)=[^\s&;'\"]+)",
    re.IGNORECASE,
)


def _sanitize_job_error(exc: Exception) -> str:
    msg = _SECRET_SCRUB_RE.sub("[REDACTED]", str(exc) or exc.__class__.__name__)
    return msg[:300]


class _SanctuaryHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _browser_icon_svg(browser_id: str) -> str:
    """Return a crisp 28x28 inline SVG emblem for recognized system browsers (aria-hidden)."""
    bid = (browser_id or "").strip().lower()
    if bid == "chrome":
        return (
            '<svg class="browser-icon" viewBox="0 0 48 48" width="28" height="28" aria-hidden="true">'
            '<circle cx="24" cy="24" r="21" fill="#4285f4"/>'
            '<path d="M24 3A21 21 0 0 1 42.2 13.5H24a10.5 10.5 0 0 0-9.1 5.25L6.5 9.2A21 21 0 0 1 24 3z" fill="#ea4335"/>'
            '<path d="M42.2 13.5A21 21 0 0 1 24 45l8.7-15.1A10.5 10.5 0 0 0 24 13.5h18.2z" fill="#fbbc05"/>'
            '<path d="M24 45A21 21 0 0 1 6.5 9.2l8.4 9.55A10.5 10.5 0 0 0 32.7 29.9L24 45z" fill="#34a853"/>'
            '<circle cx="24" cy="24" r="10.5" fill="#ffffff"/>'
            '<circle cx="24" cy="24" r="8" fill="#4285f4"/>'
            "</svg>"
        )
    if bid == "msedge":
        return (
            '<svg class="browser-icon" viewBox="0 0 48 48" width="28" height="28" aria-hidden="true">'
            '<circle cx="24" cy="24" r="20" fill="#0078d4"/>'
            '<path d="M6 25c0-10.5 8.5-19 19-19 8.2 0 15.2 5.2 17.8 12.5-3.2-3.4-8.4-5-14.2-4.2-7.8 1-12.5 6.8-12.5 13 0 5.4 3.7 9.6 8.8 10.7C14.1 39.2 6 33.4 6 25z" fill="#38bdf8"/>'
            '<path d="M16 34.5c2.8 4.4 8.2 7.5 14.3 7.5 4.8 0 9.1-1.9 12.2-5-3.8 1.5-8.4 1.6-12.6-.2-5.1-2.2-8.2-6.5-8.2-11.2 0-2.9 1.5-5.3 3.9-6.6-5.7 1.3-10.6 6.2-10.6 12.2 0 1.2.4 2.3 1 3.3z" fill="#34d399"/>'
            "</svg>"
        )
    if bid == "brave":
        return (
            '<svg class="browser-icon" viewBox="0 0 48 48" width="28" height="28" aria-hidden="true">'
            '<path d="M24 4l15 5 3 12-6 17-12 6-12-6-6-17 3-12z" fill="#fb542b"/>'
            '<path d="M24 10l9 4-2 9 3 4-10 9-10-9 3-4-2-9z" fill="#fff7ed"/>'
            '<path d="M24 22l4 5-4 4-4-4z" fill="#fb542b"/>'
            "</svg>"
        )
    if bid == "firefox":
        return (
            '<svg class="browser-icon" viewBox="0 0 48 48" width="28" height="28" aria-hidden="true">'
            '<circle cx="24" cy="24" r="20" fill="#7c3aed"/>'
            '<path d="M40 20c-1 12-9 22-20 22-9 0-16-6-16-15 0-8 5-14 12-17-3 5-2 11 2 14 4 3 10 2 13-2 2-3 2-7-1-10 5 1 9 4 10 8z" fill="#f97316"/>'
            '<circle cx="26" cy="23" r="6" fill="#facc15"/>'
            "</svg>"
        )
    return (
        '<svg class="browser-icon" viewBox="0 0 48 48" width="28" height="28" aria-hidden="true">'
        '<circle cx="24" cy="24" r="19" fill="none" stroke="#38bdf8" stroke-width="3"/>'
        '<ellipse cx="24" cy="24" rx="9" ry="19" fill="none" stroke="#d4a853" stroke-width="2.5"/>'
        '<line x1="5" y1="24" x2="43" y2="24" stroke="#38bdf8" stroke-width="2.5"/>'
        "</svg>"
    )


def render_setup_html(
    status: dict[str, Any],
    *,
    reason: str = "",
    account: str = "",
    state_dir: Path | str | None = None,
) -> str:
    """Render the single-window Account Access Setup page (/setup).

    Follows the Roshi ecosystem single-window pattern:
    - Compact 3-row info strip (Portal / Security / Shared)
    - Re-auth alert banner when opened with `?reason=reauth&account=...`
    - Prominent, instant-feedback system browser card selector (Chrome, Edge, Brave, Firefox, etc.)
    - Zero-GCP Web Sign-In + Workspace OAuth 2.0 + live connected accounts
    - `Done` navigates directly to `/` in the same window (no failed `window.close()`).
    """
    sec = auth_security_summary(state_dir=state_dir)
    crypto_label = html.escape(str(sec.get("crypto_backend", "Local encrypted vault")))
    has_oauth_client = bool(sec.get("has_shared_oauth_client", False))
    installed_browsers = detect_installed_browsers()
    pref_browser = get_preferred_browser(state_dir)
    effective_browser = resolve_browser_choice(None, state_dir=state_dir, require_chromium=False)
    selected_browser_id = pref_browser or effective_browser.get("id") or "chrome"
    selected_browser_name = effective_browser.get("name") or "Google Chrome"
    for b in installed_browsers:
        if b["id"] == selected_browser_id:
            selected_browser_name = str(b["name"])
            break
    if selected_browser_id == "system":
        selected_browser_name = "System Default Browser"

    browser_tiles_parts: list[str] = []
    for idx, b in enumerate(installed_browsers):
        bid = str(b["id"])
        bid_esc = html.escape(bid)
        bname_esc = html.escape(str(b["name"]))
        is_sel = bid == selected_browser_id
        checked_attr = " checked" if is_sel else ""
        sel_cls = " selected" if is_sel else ""
        cap_text = (
            "Live signed-in profile detected · no password needed"
            if b.get("live_attach_ready")
            else ("Web Session &amp; OAuth" if b.get("supports_web_session") else "Workspace OAuth 2.0 only")
        )
        if b.get("live_attach_ready"):
            rec_tag = '<span class="tile-tag tile-tag-live">Live Profile Ready</span>'
        elif idx == 0 and bid == "chrome":
            rec_tag = '<span class="tile-tag">Recommended</span>'
        else:
            rec_tag = ""
        browser_tiles_parts.append(
            f'<label class="browser-tile{sel_cls}" for="setup-browser-{bid_esc}" data-browser-id="{bid_esc}">'
            f'<input class="visually-hidden" type="radio" name="setup_browser" id="setup-browser-{bid_esc}" value="{bid_esc}"{checked_attr}>'
            f'{_browser_icon_svg(bid)}'
            f'<span class="tile-body">'
            f'<span class="tile-title">{bname_esc}{rec_tag}</span>'
            f'<span class="tile-sub">{cap_text}</span>'
            f"</span>"
            f'<span class="tile-check" aria-hidden="true">&#10003; Active</span>'
            f"</label>"
        )
    sys_sel = selected_browser_id == "system"
    browser_tiles_parts.append(
        f'<label class="browser-tile{" selected" if sys_sel else ""}" for="setup-browser-system" data-browser-id="system">'
        f'<input class="visually-hidden" type="radio" name="setup_browser" id="setup-browser-system" value="system"{" checked" if sys_sel else ""}>'
        f'{_browser_icon_svg("system")}'
        f'<span class="tile-body">'
        f'<span class="tile-title">System Default</span>'
        f'<span class="tile-sub">OS default browser</span>'
        f"</span>"
        f'<span class="tile-check" aria-hidden="true">&#10003; Active</span>'
        f"</label>"
    )
    browser_tiles_html = "\n          ".join(browser_tiles_parts)
    initial_browsers_json = json.dumps(
        {
            "browsers": installed_browsers,
            "preferred_browser": pref_browser,
            "effective_browser": effective_browser,
            "selected_id": selected_browser_id,
            "has_shared_oauth_client": has_oauth_client,
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    reason_clean = reason.strip().lower()
    acct_esc = html.escape(account.strip())
    reauth_banner = ""
    if reason_clean == "reauth":
        target_label = f" for <strong>{acct_esc}</strong>" if acct_esc else ""
        reauth_banner = (
            f'<div class="reauth-banner" role="alert">'
            f"<strong>Re-authentication required{target_label}</strong> &mdash; "
            f"Google Chat is online, and the saved session or OAuth token needs a fresh sign-in."
            f"</div>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Account Access Setup &mdash; {html.escape(SERVICE_NAME)}</title>
  <link rel="manifest" href="/manifest.webmanifest">
  <style>
    :root {{
      color-scheme: dark;
      --bg: #08101c;
      --panel: rgba(14, 24, 40, 0.94);
      --line: rgba(56, 189, 248, 0.24);
      --gold: #d4a853;
      --gold-bright: #f0c975;
      --cyan: #38bdf8;
      --text: #f3f6fb;
      --muted: #9eb1c8;
      --ok: #34d399;
      --warn: #f59e0b;
      --danger: #f87171;
    }}
    * {{ box-sizing: border-box; }}
    .visually-hidden {{
      position: absolute;
      clip-path: inset(50%);
      overflow: hidden;
      width: 1px;
      height: 1px;
      margin: -1px;
      padding: 0;
      border: 0;
      white-space: nowrap;
    }}
    body {{
      margin: 0;
      min-height: 100vh;
      font-family: Inter, system-ui, -apple-system, "Segoe UI", sans-serif;
      color: var(--text);
      background:
        radial-gradient(circle at 12% 8%, rgba(56, 189, 248, 0.14), transparent 32rem),
        radial-gradient(circle at 88% 12%, rgba(212, 168, 83, 0.14), transparent 30rem),
        var(--bg);
      padding: 20px 16px 40px;
    }}
    .wrap {{ max-width: 860px; margin: 0 auto; }}
    .topbar {{
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding-bottom: 14px; border-bottom: 1px solid var(--line); margin-bottom: 16px;
    }}
    .brand {{ display: flex; align-items: center; gap: 12px; }}
    .brand img {{ width: 42px; height: 42px; border-radius: 10px; }}
    .brand h1 {{ margin: 0; font-size: 1.2rem; color: var(--gold); }}
    .brand small {{ display: block; color: var(--muted); font-size: 0.82rem; }}
    .btn {{
      display: inline-flex; align-items: center; gap: 8px; padding: 10px 16px;
      min-height: 44px; border-radius: 10px; border: 1px solid var(--line);
      background: rgba(56, 189, 248, 0.12); color: var(--text);
      font: inherit; font-weight: 600; font-size: 0.92rem; cursor: pointer; text-decoration: none;
      transition: filter 0.12s ease, transform 0.12s ease, border-color 0.15s ease;
    }}
    .btn-primary {{
      background: linear-gradient(135deg, #0d9488, #0284c7);
      border-color: rgba(56, 189, 248, 0.65);
      box-shadow: 0 6px 20px rgba(2, 132, 199, 0.28);
    }}
    .btn:hover {{ filter: brightness(1.12); transform: translateY(-1px); }}
    .btn:disabled {{ opacity: 0.55; cursor: not-allowed; transform: none; }}
    .btn:focus-visible, input:focus-visible, select:focus-visible, a:focus-visible, button:focus-visible, [tabindex]:focus-visible {{
      outline: 2px solid var(--cyan); outline-offset: 2px;
    }}
    .skip-link {{
      position: fixed; inset-block-start: -120px; inset-inline-start: 14px; z-index: 200;
      padding: 9px 14px; border-radius: 8px; background: var(--cyan); color: #06101c;
      font-weight: 700; font-size: 0.86rem; text-decoration: none;
    }}
    .skip-link:focus, .skip-link:focus-visible {{ inset-block-start: 14px; }}
    .info-strip {{
      background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
      padding: 10px 14px; margin-bottom: 16px; display: grid; gap: 6px; font-size: 0.86rem;
    }}
    .info-row {{ display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap; }}
    .info-key {{ min-width: 74px; font-weight: 700; color: var(--gold); text-transform: uppercase; font-size: 0.74rem; letter-spacing: 0.06em; }}
    .info-val {{ color: var(--muted); overflow-wrap: anywhere; }}
    .reauth-banner {{
      background: rgba(245, 158, 11, 0.14); border: 1px solid rgba(245, 158, 11, 0.45);
      color: #fde68a; border-radius: 12px; padding: 12px 14px; margin-bottom: 16px; font-size: 0.9rem;
    }}
    .card {{
      background: var(--panel); border: 1px solid var(--line); border-radius: 16px;
      padding: 20px; margin-bottom: 16px; min-width: 0; max-inline-size: 100%; overflow-wrap: break-word;
    }}
    @media (max-width: 640px) {{
      .topbar {{ flex-wrap: wrap; }}
      .card {{ padding: 15px; }}
      .mode-grid {{ grid-template-columns: 1fr; }}
    }}
    .card h2 {{ margin: 0 0 14px; font-size: 1.08rem; color: var(--cyan); }}
    fieldset.picker-section {{
      border: 1px solid rgba(212, 168, 83, 0.34);
      background: linear-gradient(160deg, rgba(212, 168, 83, 0.07), rgba(56, 189, 248, 0.05));
      border-radius: 14px;
      padding: 14px 16px 16px;
      margin: 0 0 16px;
    }}
    fieldset.picker-section legend {{
      padding: 0 8px;
      font-size: 0.86rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--gold-bright);
    }}
    .picker-lead {{
      margin: 0 0 12px;
      font-size: 0.86rem;
      color: var(--muted);
    }}
    .browser-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(215px, 1fr));
      gap: 10px;
    }}
    .browser-tile {{
      position: relative;
      display: flex;
      flex-direction: row;
      align-items: center;
      gap: 12px;
      padding: 12px 14px;
      min-height: 62px;
      border-radius: 12px;
      border: 2px solid rgba(148, 163, 184, 0.24);
      background: rgba(6, 12, 22, 0.88);
      cursor: pointer;
      transition: border-color 0.14s ease, background 0.14s ease, box-shadow 0.14s ease, transform 0.12s ease;
    }}
    .browser-tile:hover {{
      border-color: rgba(56, 189, 248, 0.65);
      background: rgba(14, 28, 48, 0.96);
      transform: translateY(-1px);
    }}
    .browser-tile.selected,
    .browser-tile:has(input:checked) {{
      border-color: var(--gold-bright);
      background: linear-gradient(135deg, rgba(212, 168, 83, 0.18), rgba(56, 189, 248, 0.12));
      box-shadow: 0 0 0 1px rgba(240, 201, 117, 0.35), 0 8px 22px rgba(0, 0, 0, 0.35);
    }}
    .browser-tile:has(input:focus-visible) {{
      outline: 2px solid var(--cyan);
      outline-offset: 2px;
    }}
    .browser-icon {{ flex-shrink: 0; }}
    .tile-body {{ display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }}
    .tile-title {{
      display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
      font-size: 0.94rem; font-weight: 700; color: var(--text);
    }}
    .tile-sub {{ font-size: 0.78rem; color: var(--muted); }}
    .tile-tag {{
      font-size: 0.66rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em;
      padding: 2px 6px; border-radius: 999px;
      background: rgba(56, 189, 248, 0.18); color: #bae6fd; border: 1px solid rgba(56, 189, 248, 0.35);
    }}
    .tile-tag-live {{
      background: rgba(52, 211, 153, 0.18); color: #6ee7b7; border-color: rgba(52, 211, 153, 0.45);
    }}
    .tile-check {{
      display: none;
      flex-shrink: 0;
      font-size: 0.72rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      padding: 3px 8px;
      border-radius: 999px;
      background: rgba(212, 168, 83, 0.24);
      color: var(--gold-bright);
      border: 1px solid rgba(240, 201, 117, 0.55);
    }}
    .browser-tile.selected .tile-check,
    .browser-tile:has(input:checked) .tile-check {{
      display: inline-flex;
      align-items: center;
    }}
    fieldset.mode-section {{
      border: none; padding: 0; margin: 0 0 14px;
    }}
    fieldset.mode-section legend {{
      font-size: 0.82rem; font-weight: 600; color: var(--muted); margin-bottom: 8px; padding: 0;
    }}
    .mode-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px;
    }}
    .mode-tile {{
      display: flex; flex-direction: column; gap: 3px;
      padding: 11px 14px; border-radius: 11px;
      border: 1.5px solid rgba(56, 189, 248, 0.24);
      background: rgba(6, 12, 22, 0.85);
      cursor: pointer; transition: border-color 0.14s ease, background 0.14s ease;
    }}
    .mode-tile:hover {{ border-color: rgba(56, 189, 248, 0.6); }}
    .mode-tile.selected,
    .mode-tile:has(input:checked) {{
      border-color: var(--cyan);
      background: rgba(56, 189, 248, 0.12);
    }}
    .mode-tile:has(input:focus-visible) {{ outline: 2px solid var(--cyan); outline-offset: 2px; }}
    .mode-tile strong {{ font-size: 0.9rem; color: var(--text); }}
    .mode-tile span {{ font-size: 0.78rem; color: var(--muted); }}
    .form-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 14px;
    }}
    .field {{ display: flex; flex-direction: column; gap: 5px; }}
    .field label {{ font-size: 0.82rem; font-weight: 600; color: var(--muted); }}
    .field input {{
      font: inherit; padding: 10px 12px; min-height: 44px; border-radius: 9px;
      border: 1px solid var(--line); background: rgba(6, 12, 22, 0.92); color: var(--text); font-size: 0.92rem;
    }}
    .actions {{ display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }}
    .browser-hint {{
      margin: 0 0 14px; padding: 11px 14px; border-radius: 11px;
      background: rgba(56, 189, 248, 0.10); border: 1px solid rgba(56, 189, 248, 0.32);
      font-size: 0.86rem; color: #dbeafe; line-height: 1.5;
    }}
    .browser-hint strong {{ color: var(--gold-bright); }}
    .browser-hint .save-badge {{
      display: inline-block; margin-left: 6px; padding: 1px 7px; border-radius: 999px;
      font-size: 0.74rem; font-weight: 700;
      background: rgba(52, 211, 153, 0.16); color: var(--ok); border: 1px solid rgba(52, 211, 153, 0.4);
    }}
    .browser-hint.warn {{
      background: rgba(245, 158, 11, 0.14); border-color: rgba(245, 158, 11, 0.5); color: #fde68a;
    }}
    .oauth-panel {{
      display: none;
      margin: 0 0 14px;
      padding: 14px 16px;
      border-radius: 12px;
      background: rgba(15, 29, 49, 0.9);
      border: 1px solid rgba(52, 211, 153, 0.34);
    }}
    .oauth-panel.visible {{ display: block; }}
    .oauth-panel h3 {{ margin: 0 0 6px; font-size: 0.92rem; color: var(--ok); }}
    .oauth-panel p {{ margin: 0 0 10px; font-size: 0.82rem; color: var(--muted); line-height: 1.45; }}
    .oauth-panel .form-grid {{ margin-bottom: 10px; }}
    .oauth-ready-badge {{
      display: inline-flex; align-items: center; gap: 6px;
      padding: 4px 10px; border-radius: 999px;
      font-size: 0.78rem; font-weight: 700;
      background: rgba(52, 211, 153, 0.16); color: var(--ok); border: 1px solid rgba(52, 211, 153, 0.4);
    }}
    .live-setup-panel {{
      display: none;
      margin: 0 0 14px;
      padding: 14px 16px;
      border-radius: 12px;
      background: linear-gradient(155deg, rgba(212, 168, 83, 0.10), rgba(56, 189, 248, 0.08));
      border: 1px solid rgba(212, 168, 83, 0.45);
    }}
    .live-setup-panel.visible {{ display: block; }}
    .live-setup-panel h3 {{ margin: 0 0 6px; font-size: 0.94rem; color: var(--gold-bright); }}
    .live-setup-panel p {{ margin: 0 0 10px; font-size: 0.84rem; color: var(--text); line-height: 1.45; }}
    .live-setup-steps {{ margin: 0 0 12px; padding-left: 18px; font-size: 0.83rem; color: var(--muted); line-height: 1.55; }}
    .live-setup-steps strong {{ color: var(--text); }}
    .live-setup-status {{ font-size: 0.82rem; color: var(--cyan); margin-top: 8px; min-height: 1.1em; }}
    .mokugyo-overlay {{
      display: none; align-items: center; gap: 12px; margin-top: 12px;
      padding: 10px 14px; border-radius: 12px;
      background: rgba(8, 16, 28, 0.88); border: 1px solid rgba(212, 168, 83, 0.35);
      font-size: 0.86rem; color: var(--text);
    }}
    .mokugyo-overlay.active {{ display: flex; }}
    .mokugyo-stage {{ position: relative; width: 48px; height: 38px; flex-shrink: 0; }}
    .mokugyo-body {{
      position: absolute; left: 4px; bottom: 2px; width: 32px; height: 27px;
      object-fit: contain; animation: mokugyo-resonate 1.1s ease-in-out infinite;
    }}
    .mokugyo-mallet {{
      position: absolute; right: 0; top: 0; width: 28px; height: 28px;
      object-fit: contain; transform-origin: 85% 75%;
      animation: mallet-tap 1.1s ease-in-out infinite;
    }}
    .mokugyo-ripple {{
      position: absolute; left: 9px; top: 7px; width: 20px; height: 20px;
      border-radius: 50%; border: 2px solid var(--gold);
      opacity: 0; animation: ripple-out 1.1s ease-out infinite;
    }}
    @keyframes mallet-tap {{ 0%, 100% {{ transform: rotate(16deg); }} 45% {{ transform: rotate(-18deg); }} 60% {{ transform: rotate(8deg); }} }}
    @keyframes mokugyo-resonate {{ 0%, 42%, 100% {{ transform: scale(1); }} 50% {{ transform: scale(1.05, 0.96); }} }}
    @keyframes ripple-out {{ 0%, 44% {{ opacity: 0; transform: scale(0.5); border-color: var(--gold); }} 52% {{ opacity: 0.85; transform: scale(0.9); border-color: var(--gold); }} 100% {{ opacity: 0; transform: scale(1.9); border-color: var(--cyan); }} }}
    .status-msg {{ margin-top: 10px; font-size: 0.88rem; color: var(--cyan); min-height: 1.2em; }}
    .status-msg.ok {{ color: var(--ok); }}
    .status-msg.err {{ color: var(--danger); }}
    .acct-list {{ display: grid; gap: 8px; }}
    .acct-item {{
      display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
      padding: 10px 12px; border-radius: 10px; background: rgba(6, 12, 22, 0.75); border: 1px solid rgba(56,189,248,0.16);
    }}
    .acct-meta {{ font-size: 0.86rem; }}
    .acct-meta strong {{ color: var(--text); }}
    .acct-meta small {{ color: var(--muted); display: block; }}
  </style>
</head>
<body>
  <a class="skip-link" href="#setup-main">Skip to main content</a>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        <img src="/assets/logo.png" alt="Roshi's Google Chat MCP">
        <div>
          <h1>Account Access Setup</h1>
          <small>{html.escape(SERVICE_NAME)} &middot; Single-Window Native Auth</small>
        </div>
      </div>
      <a class="btn btn-primary" id="done-btn" href="/">Done &rarr; Dashboard</a>
    </header>

    <main id="setup-main" tabindex="-1">

    <section class="info-strip" aria-label="Setup overview">
      <div class="info-row"><span class="info-key">Portal</span><span class="info-val">Google Chat (<code>chat.google.com</code> zero-GCP Web Session &amp; Workspace REST API v1 OAuth)</span></div>
      <div class="info-row"><span class="info-key">Security</span><span class="info-val">Local encrypted vault: <code>{crypto_label}</code> &middot; on-demand reachability-gated re-auth</span></div>
      <div class="info-row"><span class="info-key">Shared</span><span class="info-val">Works identically across Antigravity, Hermes, Codex, Claude Code, VS Code, and CLI</span></div>
    </section>

    {reauth_banner}

    <section class="card">
      <h2 id="setup-form-heading">Connect or Re-Authenticate a Google Chat Account</h2>
      <form id="setup-connect-form" action="/api/v1/accounts/connect" method="POST" aria-labelledby="setup-form-heading">
        <fieldset class="picker-section" id="setup-browser">
          <legend>1. Choose Sign-In Browser</legend>
          <p class="picker-lead">Pick the installed browser where your Google accounts, saved passwords, or passkeys live.</p>
          <div class="browser-grid" id="setup-browser-grid">
            {browser_tiles_html}
          </div>
        </fieldset>

        <fieldset class="mode-section" id="setup-mode">
          <legend>2. Connection Mode</legend>
          <div class="mode-grid">
            <label class="mode-tile selected" for="setup-mode-web" data-mode="web">
              <input class="visually-hidden" type="radio" name="setup_mode" id="setup-mode-web" value="web" checked>
              <strong>Zero-GCP Web Session (Gmail &amp; Workspace)</strong>
              <span>Clean Chrome sign-in (zero unsupported flags) &middot; zero GCP setup</span>
            </label>
            <label class="mode-tile" for="setup-mode-oauth" data-mode="oauth">
              <input class="visually-hidden" type="radio" name="setup_mode" id="setup-mode-oauth" value="oauth">
              <strong>Workspace OAuth 2.0 (Live Chrome Profile)</strong>
              <span>Opens directly in your most recently active Chrome window &amp; loaded profile</span>
            </label>
          </div>
        </fieldset>

        <div class="oauth-panel" id="oauth-client-panel">
          <div id="oauth-ready-view" style="display:none;">
            <span class="oauth-ready-badge">&#10003; Local OAuth Client Ready</span>
            <p style="margin-top:8px;margin-bottom:0;">Click Sign In below to open Google OAuth directly inside your most recently active browser window &amp; loaded profile (1-click sign-in, zero flags).</p>
          </div>
          <div id="oauth-missing-view">
            <h3>One-Time Desktop OAuth Client Setup (Workspace)</h3>
            <p>To sign in with 1 click directly inside your live Chrome profile, save a Google Desktop OAuth client JSON once (stored privately at <code>~/.roshi-google-chat-mcp/oauth_client.json</code>).</p>
            <div class="actions" style="margin-bottom:10px;">
              <button class="btn" id="btn-oauth-console" type="button">1. Open Cloud Console in Selected Browser</button>
              <button class="btn" id="btn-oauth-downloads" type="button">2. Auto-Import from ~/Downloads</button>
            </div>
            <div class="form-grid">
              <div class="field">
                <label for="oauth-client-id">Or paste Desktop Client ID</label>
                <input id="oauth-client-id" type="text" placeholder="123456-....apps.googleusercontent.com" autocapitalize="none" spellcheck="false">
              </div>
              <div class="field">
                <label for="oauth-client-secret">Client Secret</label>
                <input id="oauth-client-secret" type="password" placeholder="GOCSPX-..." autocomplete="off">
              </div>
            </div>
            <div class="actions">
              <button class="btn" id="btn-oauth-save" type="button">Save OAuth Client</button>
              <span id="oauth-setup-msg" style="font-size:0.82rem;color:var(--cyan);"></span>
            </div>
          </div>
        </div>

        <div class="form-grid">
          <div class="field">
            <label for="setup-alias">Account Alias</label>
            <input id="setup-alias" name="alias" type="text" value="{acct_esc}" placeholder="e.g. personal or work" autocapitalize="none" spellcheck="false">
          </div>
          <div class="field">
            <label for="setup-label">Label (optional)</label>
            <input id="setup-label" name="label" type="text" placeholder="e.g. personal, work" autocapitalize="none" spellcheck="false">
          </div>
          <div class="field" id="setup-authuser-field">
            <label for="setup-authuser">Web authuser index</label>
            <input id="setup-authuser" name="authuser" type="number" min="0" value="0" inputmode="numeric">
          </div>
        </div>

        <div class="browser-hint" id="setup-browser-hint" role="status" aria-live="polite"></div>

        <div class="live-setup-panel" id="live-setup-panel">
          <h3 id="live-setup-title">Use Your Already Signed-In Browser Profile (No Password Needed)</h3>
          <p>Want to skip typing your Google password? Enable remote debugging once in your browser so Roshi can open Google Chat inside your existing signed-in profile:</p>
          <ol class="live-setup-steps">
            <li>Click <strong id="live-setup-step1-btn">Open Remote Debugging Page</strong> below (opens <code id="live-setup-url">chrome://inspect/#remote-debugging</code> in your running browser).</li>
            <li>Check <strong>Allow remote debugging for this browser instance</strong> on that page.</li>
            <li>Come back here &mdash; this page detects it automatically and switches to <strong>Live Profile Ready</strong> so you can sign in with 1 click.</li>
          </ol>
          <div class="actions">
            <button class="btn btn-primary" id="btn-open-remote-debugging" type="button">Open Remote Debugging Page</button>
            <button class="btn" id="btn-copy-remote-debugging" type="button">Copy URL</button>
            <button class="btn" id="btn-check-live-browser" type="button">Check Again</button>
          </div>
          <div class="live-setup-status" id="live-setup-status" role="status" aria-live="polite"></div>
        </div>

        <div class="actions">
          <button class="btn btn-primary" id="connect-btn" type="submit">Sign In with {html.escape(selected_browser_name)}</button>
          <a class="btn" href="/">Back to Dashboard</a>
        </div>
      </form>
      <div class="mokugyo-overlay" id="setup-loader" role="status" aria-live="polite">
        <div class="mokugyo-stage">
          <span class="mokugyo-ripple"></span>
          <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen mokugyo">
          <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet">
        </div>
        <div id="setup-loader-text">Waiting for Google Chat sign-in…</div>
      </div>
      <div class="status-msg" id="setup-status" role="status" aria-live="polite"></div>
    </section>

    <section class="card">
      <h2>Connected Accounts</h2>
      <div class="acct-list" id="setup-accounts">Loading accounts...</div>
    </section>
    </main>
  </div>
  <script>
    let browserInfo = {initial_browsers_json};
    let setupPollTimer = null;
    let liveWatchTimer = null;
    let saveReqSeq = 0;

    function getSelectedBrowserId() {{
      const checked = document.querySelector('input[name="setup_browser"]:checked');
      return checked ? checked.value : ((browserInfo && browserInfo.selected_id) || "chrome");
    }}

    function getSelectedMode() {{
      const checked = document.querySelector('input[name="setup_mode"]:checked');
      return checked ? checked.value : "web";
    }}

    function getSelectedBrowserObj() {{
      const val = getSelectedBrowserId();
      const list = (browserInfo && browserInfo.browsers) || [];
      return list.find(b => b.id === val) || null;
    }}

    let hasSharedOAuthClient = !!(browserInfo && browserInfo.has_shared_oauth_client);

    function syncTileSelectionClasses() {{
      const curBrowser = getSelectedBrowserId();
      document.querySelectorAll("#setup-browser-grid .browser-tile").forEach(tile => {{
        tile.classList.toggle("selected", tile.dataset.browserId === curBrowser);
      }});
      const curMode = getSelectedMode();
      document.querySelectorAll("#setup-mode .mode-tile").forEach(tile => {{
        tile.classList.toggle("selected", tile.dataset.mode === curMode);
      }});
      const authuserField = document.getElementById("setup-authuser-field");
      if (authuserField) authuserField.style.display = curMode === "web" ? "" : "none";
      const oauthPanel = document.getElementById("oauth-client-panel");
      if (oauthPanel) {{
        oauthPanel.classList.toggle("visible", curMode === "oauth");
        const readyView = document.getElementById("oauth-ready-view");
        const missingView = document.getElementById("oauth-missing-view");
        if (readyView) readyView.style.display = hasSharedOAuthClient ? "block" : "none";
        if (missingView) missingView.style.display = hasSharedOAuthClient ? "none" : "block";
      }}
    }}

    function updateBrowserHint(saveState) {{
      syncTileSelectionClasses();
      const hint = document.getElementById("setup-browser-hint");
      const btn = document.getElementById("connect-btn");
      const mode = getSelectedMode();
      const selVal = getSelectedBrowserId();
      const bObj = getSelectedBrowserObj();
      const label = bObj ? bObj.name : (selVal === "system" ? "System Default Browser" : selVal);
      const badgeHtml = saveState === "saved"
        ? ' <span class="save-badge">&#10003; Saved default</span>'
        : (saveState === "saving" ? ' <span class="save-badge">Saving…</span>' : "");

      const liveReady = !!(bObj && bObj.live_attach_ready);
      const canLiveAttach = !!(mode === "web" && bObj && bObj.supports_web_session);
      const inspectUrl = (bObj && bObj.remote_debugging_url) || (selVal === "msedge" ? "edge://inspect/#remote-debugging" : "chrome://inspect/#remote-debugging");

      // Keep tile badges & subtitles synced whenever live_attach_ready changes dynamically
      ((browserInfo && browserInfo.browsers) || []).forEach(b => {{
        const tile = document.querySelector(`#setup-browser-grid .browser-tile[data-browser-id="${{b.id}}"]`);
        if (!tile) return;
        const sub = tile.querySelector(".tile-sub");
        if (sub) {{
          sub.textContent = b.live_attach_ready
            ? "Live signed-in profile detected · no password needed"
            : (b.supports_web_session ? "Web Session & OAuth" : "Workspace OAuth 2.0 only");
        }}
        const titleEl = tile.querySelector(".tile-title");
        if (titleEl) {{
          const existingTag = titleEl.querySelector(".tile-tag");
          if (b.live_attach_ready) {{
            if (existingTag) {{
              existingTag.className = "tile-tag tile-tag-live";
              existingTag.textContent = "Live Profile Ready";
            }} else {{
              const sp = document.createElement("span");
              sp.className = "tile-tag tile-tag-live";
              sp.textContent = "Live Profile Ready";
              titleEl.appendChild(sp);
            }}
          }}
        }}
      }});

      const livePanel = document.getElementById("live-setup-panel");
      if (livePanel) {{
        const showGuide = canLiveAttach && !liveReady;
        livePanel.classList.toggle("visible", showGuide);
        if (showGuide) {{
          const titleEl = document.getElementById("live-setup-title");
          const urlEl = document.getElementById("live-setup-url");
          const openBtn = document.getElementById("btn-open-remote-debugging");
          const stepBtn = document.getElementById("live-setup-step1-btn");
          if (titleEl) titleEl.textContent = "Use Your Already Signed-In " + label + " Profile (No Password Needed)";
          if (urlEl) urlEl.textContent = inspectUrl;
          if (openBtn) openBtn.textContent = "Open " + inspectUrl + " in " + label;
          if (stepBtn) stepBtn.textContent = "Open " + inspectUrl + " in " + label;
        }} else if (liveWatchTimer) {{
          clearInterval(liveWatchTimer);
          liveWatchTimer = null;
        }}
      }}

      if (btn && !btn.disabled) {{
        if (mode === "oauth") {{
          btn.textContent = "Sign In in Live " + label + " (OAuth)";
          btn.classList.add("btn-primary");
        }} else if (liveReady) {{
          btn.textContent = "Sign In in Live " + label;
          btn.classList.add("btn-primary");
        }} else {{
          btn.textContent = "Or Sign In with Dedicated " + label + " Profile";
          btn.classList.remove("btn-primary");
        }}
      }}

      if (mode === "web" && bObj && !bObj.supports_web_session) {{
        hint.className = "browser-hint warn";
        hint.innerHTML = `<strong>${{label}}</strong> works for Workspace OAuth 2.0, while Zero-GCP Web Session requires a Chromium browser (such as Google Chrome, Brave, or Edge). Switch Connection Mode to Workspace OAuth 2.0 or pick a Chromium browser above.${{badgeHtml}}`;
        return;
      }}
      hint.className = "browser-hint";
      if (mode === "oauth") {{
        hint.innerHTML = `Opens Google OAuth directly inside your most recently active <strong>${{label}}</strong> window, keeping your loaded browser profile (1-click sign-in, zero flags).${{badgeHtml}}`;
      }} else if (liveReady) {{
        hint.innerHTML = `<strong>Live ${{label}} profile detected!</strong> Opens <code>chat.google.com</code> directly as a tab inside your already-open <strong>${{label}}</strong> window (no password re-typing!). Click <strong>Allow</strong> on ${{label}}'s prompt if shown; the temporary tab closes automatically once saved.${{badgeHtml}}`;
      }} else {{
        hint.innerHTML = `<strong>${{label}}</strong> does not have remote debugging enabled yet. Use the 1-click helper below to open <code>${{inspectUrl}}</code> and sign in with your existing profile (no password needed), or click the Sign In button to use a clean dedicated profile.${{badgeHtml}}`;
      }}
    }}

    async function refreshBrowserDetection(showFeedback) {{
      const stEl = document.getElementById("live-setup-status");
      try {{
        const res = await fetch("/api/v1/auth/browsers");
        if (!res.ok) return false;
        const fresh = await res.json();
        browserInfo = {{ ...browserInfo, ...fresh }};
        updateBrowserHint("");
        const bObj = getSelectedBrowserObj();
        if (bObj && bObj.live_attach_ready) {{
          if (liveWatchTimer) {{
            clearInterval(liveWatchTimer);
            liveWatchTimer = null;
          }}
          if (stEl) stEl.textContent = "";
          return true;
        }}
        if (showFeedback && stEl) {{
          stEl.textContent = "Still waiting — make sure 'Allow remote debugging for this browser instance' is checked in " + (bObj ? bObj.name : "your browser") + ".";
        }}
      }} catch (_err) {{}}
      return false;
    }}

    const btnOpenRemote = document.getElementById("btn-open-remote-debugging");
    if (btnOpenRemote) {{
      btnOpenRemote.addEventListener("click", async () => {{
        const stEl = document.getElementById("live-setup-status");
        const bId = getSelectedBrowserId();
        const bObj = getSelectedBrowserObj();
        const bLabel = bObj ? bObj.name : bId;
        if (stEl) stEl.textContent = "Opening remote debugging settings in " + bLabel + "…";
        try {{
          const res = await fetch("/api/v1/auth/open-remote-debugging", {{
            method: "POST",
            headers: {{"Content-Type": "application/json"}},
            body: JSON.stringify({{ browser: bId }}),
          }});
          const data = await res.json();
          if (!res.ok || data.error) {{
            if (stEl) stEl.textContent = "Error: " + (data.error || ("HTTP " + res.status));
            return;
          }}
          if (data.live_attach_ready) {{
            await refreshBrowserDetection(false);
            return;
          }}
          if (stEl) {{
            stEl.textContent = "Opened " + data.inspect_url + " in " + data.browser_name + ". Check 'Allow remote debugging for this browser instance' — watching automatically…";
          }}
          if (!liveWatchTimer) {{
            liveWatchTimer = setInterval(() => refreshBrowserDetection(false), 2000);
          }}
        }} catch (err) {{
          if (stEl) stEl.textContent = "Request failed: " + err;
        }}
      }});
    }}

    const btnCopyRemote = document.getElementById("btn-copy-remote-debugging");
    if (btnCopyRemote) {{
      btnCopyRemote.addEventListener("click", async () => {{
        const url = (document.getElementById("live-setup-url") || {{}}).textContent || "chrome://inspect/#remote-debugging";
        const stEl = document.getElementById("live-setup-status");
        try {{
          await navigator.clipboard.writeText(url);
          if (stEl) stEl.textContent = "Copied " + url + " — paste it into your browser address bar and check Allow remote debugging.";
        }} catch (_err) {{
          if (stEl) stEl.textContent = "Paste this into your browser address bar: " + url;
        }}
      }});
    }}

    const btnCheckLive = document.getElementById("btn-check-live-browser");
    if (btnCheckLive) {{
      btnCheckLive.addEventListener("click", () => refreshBrowserDetection(true));
    }}

    async function savePreferredBrowser(browserId) {{
      const seq = ++saveReqSeq;
      updateBrowserHint("saving");
      try {{
        const res = await fetch("/api/v1/auth/browser", {{
          method: "POST",
          headers: {{"Content-Type": "application/json"}},
          body: JSON.stringify({{ browser: browserId }}),
        }});
        if (res.ok && seq === saveReqSeq) {{
          browserInfo = await res.json();
          updateBrowserHint("saved");
        }}
      }} catch (_err) {{
        if (seq === saveReqSeq) updateBrowserHint("");
      }}
    }}

    document.querySelectorAll('input[name="setup_browser"]').forEach(radio => {{
      const onPick = () => savePreferredBrowser(radio.value);
      radio.addEventListener("input", onPick);
      radio.addEventListener("change", onPick);
    }});

    document.querySelectorAll('input[name="setup_mode"]').forEach(radio => {{
      const onMode = () => updateBrowserHint("");
      radio.addEventListener("input", onMode);
      radio.addEventListener("change", onMode);
    }});

    async function callOAuthSetup(payload, pendingMsg) {{
      const msgEl = document.getElementById("oauth-setup-msg");
      if (msgEl) msgEl.textContent = pendingMsg;
      try {{
        const res = await fetch("/api/v1/auth/oauth-client", {{
          method: "POST",
          headers: {{"Content-Type": "application/json"}},
          body: JSON.stringify({{ ...payload, browser: getSelectedBrowserId() }}),
        }});
        const data = await res.json();
        if (!res.ok || data.error) {{
          if (msgEl) msgEl.textContent = "Error: " + (data.error || ("HTTP " + res.status));
          return;
        }}
        if (data.status === "oauth_client_ready") {{
          hasSharedOAuthClient = true;
          updateBrowserHint("");
          if (msgEl) msgEl.textContent = "Saved OAuth client (" + (data.client_id_masked || "ready") + ").";
        }} else if (data.opened_in_browser) {{
          if (msgEl) msgEl.textContent = "Opened Google Cloud Console in your live browser. Download the Desktop OAuth JSON, then click Auto-Import.";
        }} else {{
          if (msgEl) msgEl.textContent = "No client_secret_*.json found in ~/Downloads yet. Download it from Cloud Console or paste Client ID + Secret above.";
        }}
      }} catch (err) {{
        if (msgEl) msgEl.textContent = "Request failed: " + err;
      }}
    }}

    const btnOAuthConsole = document.getElementById("btn-oauth-console");
    if (btnOAuthConsole) {{
      btnOAuthConsole.addEventListener("click", () => callOAuthSetup({{ open_console: true }}, "Opening Google Cloud Console in your selected browser…"));
    }}
    const btnOAuthDl = document.getElementById("btn-oauth-downloads");
    if (btnOAuthDl) {{
      btnOAuthDl.addEventListener("click", () => callOAuthSetup({{ import_from_downloads: true }}, "Checking ~/Downloads for client_secret_*.json…"));
    }}
    const btnOAuthSave = document.getElementById("btn-oauth-save");
    if (btnOAuthSave) {{
      btnOAuthSave.addEventListener("click", () => {{
        const cid = document.getElementById("oauth-client-id").value.trim();
        const csec = document.getElementById("oauth-client-secret").value.trim();
        if (!cid || !csec) {{
          document.getElementById("oauth-setup-msg").textContent = "Enter both Client ID and Client Secret first.";
          return;
        }}
        callOAuthSetup({{ client_id: cid, client_secret: csec }}, "Saving OAuth client privately…");
      }});
    }}

    function setSetupPolling(active) {{
      if (active && !setupPollTimer) {{
        setupPollTimer = setInterval(loadAccounts, 1500);
      }} else if (!active && setupPollTimer) {{
        clearInterval(setupPollTimer);
        setupPollTimer = null;
      }}
    }}

    function esc(s) {{
      return String(s ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }}

    async function loadAccounts() {{
      const box = document.getElementById("setup-accounts");
      const loader = document.getElementById("setup-loader");
      const loaderText = document.getElementById("setup-loader-text");
      const st = document.getElementById("setup-status");
      const btn = document.getElementById("connect-btn");
      try {{
        const res = await fetch("/api/v1/accounts");
        const data = await res.json();
        const accts = data.accounts || [];
        const job = data.active_job;
        if (job && job.status === "running") {{
          loaderText.textContent = job.message || "Waiting for Google Chat sign-in…";
          loader.classList.add("active");
          btn.disabled = true;
          setSetupPolling(true);
        }} else {{
          loader.classList.remove("active");
          btn.disabled = false;
          updateBrowserHint("");
          setSetupPolling(false);
          if (job && job.status === "completed") {{
            st.className = "status-msg ok";
            st.textContent = job.message || "Connected! Click Done to open the Dashboard.";
          }} else if (job && job.status === "failed") {{
            st.className = "status-msg err";
            st.textContent = job.error || job.message || "Sign-in failed.";
          }}
        }}
        if (!accts.length) {{
          box.innerHTML = '<div style="color:#9eb1c8;font-size:0.88rem;">No accounts connected yet. Pick your browser above and click Sign In.</div>';
          return;
        }}
        box.innerHTML = accts.map(a => `
          <div class="acct-item">
            <div class="acct-meta">
              <strong>${{esc(a.alias)}}</strong> ${{a.is_default ? '&#9733; default' : ''}} (${{esc(a.mode)}}${{a.browser ? ' &middot; ' + esc(a.browser) : ''}})
              <small>${{esc(a.email || 'no email detected')}} &middot; verified: ${{esc(a.last_verified_at || 'never')}}</small>
            </div>
            <div class="actions">
              ${{a.mode === 'web' ? `<button class="btn" type="button" data-setup-act="refresh" data-alias="${{esc(a.alias)}}">Silent Refresh</button>` : ''}}
              <button class="btn" type="button" data-setup-act="set_default" data-alias="${{esc(a.alias)}}">Set Default</button>
            </div>
          </div>
        `).join("");
      }} catch (err) {{
        box.textContent = "Failed to load accounts: " + err;
      }}
    }}

    document.getElementById("setup-accounts").addEventListener("click", async (ev) => {{
      const btn = ev.target.closest("button[data-setup-act]");
      if (!btn) return;
      const act = btn.dataset.setupAct;
      const alias = btn.dataset.alias;
      if (!alias) return;
      if (act === "refresh") {{
        const st = document.getElementById("setup-status");
        st.className = "status-msg";
        st.textContent = "Running silent headless refresh for " + alias + "...";
        const res = await fetch("/api/v1/accounts/refresh", {{
          method: "POST",
          headers: {{"Content-Type": "application/json"}},
          body: JSON.stringify({{ account: alias }}),
        }});
        const data = await res.json();
        st.textContent = data.error ? ("Error: " + data.error) : ("Refresh started for " + alias + ".");
        setSetupPolling(true);
        setTimeout(loadAccounts, 1200);
      }} else if (act === "set_default") {{
        await fetch("/api/v1/accounts/action", {{
          method: "POST",
          headers: {{"Content-Type": "application/json"}},
          body: JSON.stringify({{ action: "set_default", account: alias }}),
        }});
        loadAccounts();
      }}
    }});

    document.getElementById("setup-connect-form").addEventListener("submit", async (ev) => {{
      ev.preventDefault();
      const st = document.getElementById("setup-status");
      const loader = document.getElementById("setup-loader");
      const loaderText = document.getElementById("setup-loader-text");
      const browserId = getSelectedBrowserId();
      const mode = getSelectedMode();
      const bObj = getSelectedBrowserObj();
      const bLabel = bObj ? bObj.name : (browserId === "system" ? "System Default Browser" : browserId);
      st.className = "status-msg";
      st.textContent = "";
      loaderText.textContent = "Opening sign-in flow in " + bLabel + "…";
      loader.classList.add("active");
      try {{
        const res = await fetch("/api/v1/accounts/connect", {{
          method: "POST",
          headers: {{"Content-Type": "application/json"}},
          body: JSON.stringify({{
            alias: document.getElementById("setup-alias").value.trim(),
            mode: mode,
            browser: browserId,
            label: document.getElementById("setup-label").value.trim(),
            authuser: parseInt(document.getElementById("setup-authuser").value || "0", 10),
          }}),
        }});
        const data = await res.json();
        if (!res.ok || data.error) {{
          loader.classList.remove("active");
          st.className = "status-msg err";
          st.textContent = "Error: " + (data.error || ("HTTP " + res.status));
          return;
        }}
        st.textContent = "Sign-in launched in " + (data.browser_name || bLabel) + ". Complete sign-in there, then click Done.";
        setSetupPolling(true);
        setTimeout(loadAccounts, 1200);
      }} catch (err) {{
        loader.classList.remove("active");
        st.className = "status-msg err";
        st.textContent = "Request failed: " + err;
      }}
    }});

    function syncSetupDocumentLocale() {{
      try {{
        const sp = new URLSearchParams(window.location.search).get("lang");
        const raw = sp || (navigator.languages && navigator.languages[0]) || navigator.language || "en";
        const loc = (typeof Intl !== "undefined" && Intl.Locale) ? new Intl.Locale(raw) : null;
        const base = loc ? loc.language : String(raw).split("-")[0].toLowerCase();
        document.documentElement.lang = sp ? raw : (base || "en");
        document.documentElement.dir = ["ar", "he", "fa", "ur"].includes(base) ? "rtl" : "ltr";
      }} catch (_) {{}}
    }}

    syncSetupDocumentLocale();
    updateBrowserHint("");
    loadAccounts();
  </script>
</body>
</html>
"""


def render_dashboard_html(status: dict[str, Any]) -> str:
    """Render the Roshi midnight-navy / gold / cyan Sanctuary Status & Hosting Dashboard."""
    svc_name = html.escape(SERVICE_NAME)
    svc_tagline = html.escape(SERVICE_TAGLINE)
    svc_version = html.escape(str(__version__))
    canonical = html.escape(CANONICAL_URL)
    sm_url = html.escape(f"{SERVER_MANAGER_URL.rstrip('/')}/")
    cli_prog = html.escape(CLI_PROG)
    initial_json = json.dumps(status, ensure_ascii=False).replace("</", "<\\/")
    app_install_widget = render_app_install_widget(APP_NAME, CANONICAL_URL)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="theme-color" content="#08101c" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <link rel="icon" type="image/png" href="/assets/logo.png" />
  <title>{svc_name} — Sanctuary Hosting Dashboard</title>
  <style>
    :root {{
      --bg: #08101c;
      --surface: #0f1929;
      --surface-2: #152238;
      --border: rgba(212, 168, 83, 0.24);
      --border-cyan: rgba(56, 189, 248, 0.30);
      --gold: #d4a853;
      --gold-bright: #f0c975;
      --cyan: #38bdf8;
      --green: #34d399;
      --amber: #fbbf24;
      --red: #f87171;
      --text: #e8eef7;
      --muted: #93a4bd;
      --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: var(--sans);
      background:
        radial-gradient(900px 460px at 15% -10%, rgba(56, 189, 248, 0.12), transparent 60%),
        radial-gradient(800px 420px at 88% 0%, rgba(212, 168, 83, 0.14), transparent 58%),
        var(--bg);
      color: var(--text);
      min-height: 100vh;
      line-height: 1.5;
    }}
    a {{ color: var(--cyan); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .sr-only {{
      position: absolute; width: 1px; height: 1px; overflow: hidden;
      clip-path: inset(50%); white-space: nowrap; border: 0; padding: 0; margin: -1px;
    }}
    .skip-link {{
      position: fixed; inset-block-start: -120px; inset-inline-start: 14px; z-index: 200;
      padding: 9px 14px; border-radius: 8px; background: var(--cyan); color: #06101c;
      font-weight: 700; font-size: 0.86rem; text-decoration: none;
    }}
    .skip-link:focus, .skip-link:focus-visible {{ inset-block-start: 14px; }}
    a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, [tabindex]:focus-visible {{
      outline: 2px solid var(--cyan); outline-offset: 2px;
    }}
    .wrap {{ max-width: 1040px; margin: 0 auto; padding: 28px 20px 56px; }}
    header.hero {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 18px;
      padding: 22px 24px;
      border-radius: 18px;
      background: linear-gradient(145deg, rgba(15,25,41,0.96), rgba(21,34,56,0.92));
      border: 1px solid var(--border);
      box-shadow: 0 18px 48px rgba(0, 0, 0, 0.35);
      margin-bottom: 22px;
    }}
    .brand {{ display: flex; align-items: center; gap: 16px; }}
    .brand img {{
      width: 58px; height: 58px; object-fit: contain;
      filter: drop-shadow(0 0 14px rgba(212, 168, 83, 0.28));
    }}
    .brand h1 {{ margin: 0; font-size: 1.45rem; letter-spacing: 0.01em; color: var(--gold-bright); }}
    .brand .sub {{ color: var(--muted); font-size: 0.9rem; margin-top: 2px; }}
    .pill {{
      display: inline-flex; align-items: center; gap: 8px;
      padding: 7px 14px; border-radius: 999px;
      font-weight: 700; font-size: 0.82rem; letter-spacing: 0.05em;
      text-transform: uppercase;
      border: 1px solid var(--border-cyan);
      background: rgba(56, 189, 248, 0.12);
      color: var(--cyan);
    }}
    .pill.intranet {{
      border-color: rgba(212, 168, 83, 0.55);
      background: rgba(212, 168, 83, 0.16);
      color: var(--gold-bright);
    }}
    .pill .dot {{
      width: 9px; height: 9px; border-radius: 50%;
      background: currentColor; box-shadow: 0 0 10px currentColor;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 18px 20px;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.24);
      min-width: 0;
      max-inline-size: 100%;
      overflow-wrap: break-word;
    }}
    .card h2 {{
      margin: 0 0 12px;
      font-size: 1.02rem;
      color: var(--gold);
      letter-spacing: 0.02em;
      display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    }}
    .metric-label {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
    .metric-val {{ font-size: 1.65rem; font-weight: 700; color: var(--text); margin-top: 4px; }}
    .metric-note {{ font-size: 0.82rem; color: var(--muted); margin-top: 4px; }}
    .two-col {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 18px; margin-bottom: 20px; }}
    .btn-row {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 14px; }}
    button {{
      cursor: pointer;
      border-radius: 10px;
      padding: 10px 16px;
      font-weight: 600;
      font-size: 0.9rem;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      transition: transform 0.12s ease, border-color 0.15s ease, background 0.15s ease;
    }}
    button:hover {{ border-color: var(--gold); transform: translateY(-1px); }}
    button.primary {{
      background: linear-gradient(135deg, #d4a853, #b58932);
      color: #08101c;
      border-color: #f0c975;
    }}
    button.primary.local-switch {{
      background: linear-gradient(135deg, #38bdf8, #0284c7);
      color: #06101c;
      border-color: #7dd3fc;
    }}
    button:disabled {{ opacity: 0.5; cursor: not-allowed; transform: none; }}
    .kv {{ display: flex; justify-content: space-between; gap: 12px; padding: 8px 0; border-bottom: 1px solid rgba(147,164,189,0.12); font-size: 0.9rem; }}
    .kv:last-child {{ border-bottom: none; }}
    .kv .k {{ color: var(--muted); }}
    .kv .v {{ font-family: var(--mono); color: var(--text); text-align: right; word-break: break-all; }}
    pre.code {{
      background: #060c16;
      border: 1px solid rgba(56, 189, 248, 0.22);
      border-radius: 12px;
      padding: 13px 15px;
      overflow-x: auto;
      max-inline-size: 100%;
      font-family: var(--mono);
      font-size: 0.82rem;
      color: #cfe7ff;
      margin: 10px 0 0;
    }}
    @media (max-width: 640px) {{
      .wrap {{ padding: 16px 12px 42px; }}
      header.hero {{ padding: 16px; }}
      .card {{ padding: 14px 15px; }}
      .form-grid {{ grid-template-columns: 1fr; }}
      search.chat-search-wrap {{ min-width: 0; }}
      .chat-search-form input[type="search"] {{ min-width: 0; width: 100%; }}
      .modal-card {{ padding: 16px; }}
    }}
    .token-box {{
      margin-top: 10px;
      padding: 10px 12px;
      border-radius: 10px;
      background: rgba(212, 168, 83, 0.09);
      border: 1px dashed rgba(212, 168, 83, 0.45);
      font-family: var(--mono);
      font-size: 0.86rem;
      word-break: break-all;
      display: none;
    }}
    .auth-banner {{
      display: none;
      margin-bottom: 18px;
      padding: 14px 18px;
      border-radius: 14px;
      background: rgba(251, 191, 36, 0.12);
      border: 1px solid rgba(251, 191, 36, 0.4);
    }}
    .auth-banner input {{
      background: #08101c;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      font-family: var(--mono);
      width: 280px;
      max-width: 100%;
    }}
    .toast {{
      position: fixed; right: 20px; bottom: 20px;
      padding: 11px 16px; border-radius: 12px;
      background: #12233b; border: 1px solid var(--gold);
      color: var(--text); font-size: 0.88rem;
      box-shadow: 0 12px 32px rgba(0,0,0,0.45);
      display: none; z-index: 40;
    }}
    /* Zen Mokugyo & Mallet Loader */
    .mokugyo-overlay {{
      display: none; align-items: center; gap: 14px;
      padding: 10px 14px; border-radius: 12px;
      background: rgba(8, 16, 28, 0.86);
      border: 1px solid rgba(212, 168, 83, 0.35);
      margin-bottom: 16px;
    }}
    .mokugyo-overlay.active {{ display: flex; }}
    .mokugyo-stage {{ position: relative; width: 52px; height: 42px; flex-shrink: 0; }}
    .mokugyo-body {{
      position: absolute; left: 4px; bottom: 2px; width: 36px; height: 30px;
      object-fit: contain; animation: mokugyo-resonate 1.1s ease-in-out infinite;
    }}
    .mokugyo-mallet {{
      position: absolute; right: 0; top: 0; width: 32px; height: 32px;
      object-fit: contain; transform-origin: 85% 75%;
      animation: mallet-tap 1.1s ease-in-out infinite;
    }}
    .mokugyo-ripple {{
      position: absolute; left: 10px; top: 8px; width: 22px; height: 22px;
      border-radius: 50%; border: 2px solid var(--gold);
      opacity: 0; animation: ripple-out 1.1s ease-out infinite;
    }}
    @keyframes mallet-tap {{
      0%, 100% {{ transform: rotate(16deg); }}
      45% {{ transform: rotate(-18deg); }}
      60% {{ transform: rotate(8deg); }}
    }}
    @keyframes mokugyo-resonate {{
      0%, 42%, 100% {{ transform: scale(1); }}
      50% {{ transform: scale(1.05, 0.96); }}
    }}
    @keyframes ripple-out {{
      0%, 44% {{ opacity: 0; transform: scale(0.5); border-color: var(--gold); }}
      52% {{ opacity: 0.85; transform: scale(0.9); border-color: var(--gold); }}
      100% {{ opacity: 0; transform: scale(1.9); border-color: var(--cyan); }}
    }}
    /* Multi-Account Manager & Connect Modal */
    .accounts-card {{ margin-bottom: 20px; }}
    .accounts-header-actions {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .accounts-list {{ display: flex; flex-direction: column; gap: 10px; margin-top: 8px; }}
    .account-row {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 12px; padding: 13px 15px; border-radius: 12px;
      background: rgba(21, 34, 56, 0.72);
      border: 1px solid rgba(212, 168, 83, 0.18);
    }}
    .account-info {{ display: flex; flex-direction: column; gap: 4px; min-width: 220px; flex: 1; }}
    .account-title-line {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
    .account-alias {{ font-weight: 700; font-size: 0.98rem; color: var(--text); }}
    .account-email {{ font-size: 0.86rem; color: var(--muted); font-family: var(--mono); }}
    .account-meta {{ font-size: 0.78rem; color: var(--muted); display: flex; flex-wrap: wrap; gap: 10px; }}
    .badge {{
      display: inline-flex; align-items: center; gap: 4px;
      padding: 2px 9px; border-radius: 999px;
      font-size: 0.72rem; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase;
      border: 1px solid var(--border); background: rgba(147, 164, 189, 0.12); color: var(--text);
    }}
    .badge-web {{ border-color: rgba(56, 189, 248, 0.45); background: rgba(56, 189, 248, 0.14); color: var(--cyan); }}
    .badge-oauth {{ border-color: rgba(52, 211, 153, 0.45); background: rgba(52, 211, 153, 0.14); color: var(--green); }}
    .badge-sa {{ border-color: rgba(251, 191, 36, 0.45); background: rgba(251, 191, 36, 0.14); color: var(--amber); }}
    .badge-default {{ border-color: rgba(212, 168, 83, 0.65); background: rgba(212, 168, 83, 0.20); color: var(--gold-bright); }}
    .label-pills {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 2px; }}
    .label-pill {{
      display: inline-flex; align-items: center; gap: 5px;
      padding: 2px 8px; border-radius: 999px;
      font-size: 0.74rem; font-weight: 600;
      background: rgba(56, 189, 248, 0.10); border: 1px solid rgba(56, 189, 248, 0.28); color: #bae6fd;
    }}
    .label-pill button {{
      padding: 0 3px; border: none; background: transparent; color: var(--muted);
      font-size: 0.85rem; line-height: 1; border-radius: 4px;
    }}
    .label-pill button:hover {{ color: var(--red); transform: none; }}
    .account-actions {{ display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }}
    .btn-sm {{ padding: 6px 11px; font-size: 0.8rem; border-radius: 8px; }}
    .btn-danger {{ border-color: rgba(248, 113, 113, 0.35); color: #fca5a5; }}
    .btn-danger:hover {{ border-color: var(--red); background: rgba(248, 113, 113, 0.14); }}
    .accounts-empty {{
      padding: 20px; border-radius: 12px; text-align: center;
      border: 1px dashed rgba(212, 168, 83, 0.32); background: rgba(8, 16, 28, 0.45);
      color: var(--muted); font-size: 0.9rem;
    }}
    .modal-backdrop {{
      display: none; position: fixed; inset: 0; z-index: 60;
      background: rgba(4, 9, 17, 0.78); backdrop-filter: blur(5px);
      align-items: center; justify-content: center; padding: 18px;
    }}
    .modal-backdrop.open {{ display: flex; }}
    .modal-card {{
      width: 100%; max-width: 520px;
      background: linear-gradient(155deg, #0f1929, #132238);
      border: 1px solid rgba(212, 168, 83, 0.42);
      border-radius: 18px; padding: 22px 24px;
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.6);
    }}
    .modal-head {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; }}
    .modal-head h3 {{ margin: 0; font-size: 1.15rem; color: var(--gold-bright); }}
    .modal-callout {{
      padding: 12px 14px; border-radius: 12px; margin-bottom: 14px;
      background: rgba(56, 189, 248, 0.08); border: 1px solid rgba(56, 189, 248, 0.28);
      font-size: 0.84rem; color: #d7ecff; line-height: 1.45;
    }}
    .modal-callout strong {{ color: var(--gold-bright); }}
    .form-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
    .form-field {{ display: flex; flex-direction: column; gap: 5px; margin-bottom: 10px; }}
    .form-field label {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
    .form-field input[type="text"], .form-field input[type="number"], .form-field select {{
      background: #08101c; color: var(--text);
      border: 1px solid var(--border); border-radius: 9px;
      padding: 9px 11px; font-size: 0.9rem; font-family: var(--sans);
    }}
    .form-field input:focus, .form-field select:focus {{ outline: none; border-color: var(--cyan); }}
    .visually-hidden {{
      position: absolute; clip-path: inset(50%); overflow: hidden;
      width: 1px; height: 1px; margin: -1px; padding: 0; border: 0; white-space: nowrap;
    }}
    .modal-browser-picker {{
      border: 1px solid rgba(212, 168, 83, 0.34);
      background: linear-gradient(155deg, rgba(212, 168, 83, 0.08), rgba(56, 189, 248, 0.05));
      border-radius: 12px; padding: 10px 12px 12px; margin: 0 0 12px;
    }}
    .modal-browser-picker legend {{
      padding: 0 6px; font-size: 0.76rem; font-weight: 700; text-transform: uppercase;
      letter-spacing: 0.06em; color: var(--gold-bright);
    }}
    .modal-browser-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 8px;
    }}
    .modal-browser-tile {{
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      padding: 9px 11px; border-radius: 10px;
      border: 2px solid rgba(148, 163, 184, 0.24);
      background: #08101c; cursor: pointer; font-size: 0.86rem; font-weight: 600; color: var(--text);
      transition: border-color 0.14s ease, background 0.14s ease;
    }}
    .modal-browser-tile:hover {{ border-color: rgba(56, 189, 248, 0.6); }}
    .modal-browser-tile.selected,
    .modal-browser-tile:has(input:checked) {{
      border-color: var(--gold-bright);
      background: rgba(212, 168, 83, 0.16);
    }}
    .modal-browser-tile:has(input:focus-visible) {{ outline: 2px solid var(--cyan); outline-offset: 2px; }}
    .modal-browser-badge {{
      display: none; font-size: 0.7rem; font-weight: 700; color: var(--gold-bright);
      text-transform: uppercase; letter-spacing: 0.04em;
    }}
    .modal-browser-tile.selected .modal-browser-badge,
    .modal-browser-tile:has(input:checked) .modal-browser-badge {{ display: inline; }}
    .modal-browser-note {{ font-size: 0.78rem; color: var(--muted); margin-top: 8px; }}
    .form-check {{ display: flex; align-items: center; gap: 8px; font-size: 0.88rem; color: var(--text); margin: 4px 0 12px; }}
    .modal-status-msg {{ font-size: 0.84rem; color: var(--muted); margin-top: 8px; }}
    .modal-status-msg.err {{ color: var(--red); }}
    .modal-status-msg.ok {{ color: var(--green); }}
    /* Sanctuary Google Chat Explorer */
    .chat-workspace {{ margin-bottom: 20px; }}
    .chat-toolbar {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 10px; margin-bottom: 12px;
    }}
    .chat-acct-pills {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
    .acct-filter-pill {{
      padding: 5px 11px; border-radius: 999px; font-size: 0.78rem; font-weight: 600;
      border: 1px solid var(--border); background: rgba(8, 16, 28, 0.7); color: var(--muted);
    }}
    .acct-filter-pill.active {{
      border-color: var(--gold-bright); background: rgba(212, 168, 83, 0.18); color: var(--gold-bright);
    }}
    .acct-filter-pill:focus-visible, .space-item:focus-visible, .type-tab:focus-visible {{
      outline: 2px solid var(--cyan); outline-offset: 2px;
    }}
    search.chat-search-wrap {{ display: block; flex: 1; min-width: 260px; }}
    .chat-search-form {{
      display: flex; flex-wrap: wrap; align-items: center; gap: 8px; width: 100%;
    }}
    .chat-search-form input[type="search"] {{
      flex: 1; min-width: 190px; background: #08101c; color: var(--text);
      border: 1px solid var(--border); border-radius: 9px; padding: 8px 12px;
      font-size: 0.88rem; font-family: var(--sans);
    }}
    .chat-search-form input[type="search"]:focus {{ outline: none; border-color: var(--cyan); }}
    .regex-toggle {{
      display: inline-flex; align-items: center; gap: 5px; font-size: 0.78rem; color: var(--muted);
      cursor: pointer; user-select: none; padding: 4px 6px;
    }}
    .reauth-banner {{
      display: none; padding: 11px 14px; border-radius: 12px; margin-bottom: 12px;
      background: rgba(251, 191, 36, 0.10); border: 1px solid rgba(251, 191, 36, 0.42);
      color: #fde68a; font-size: 0.84rem;
    }}
    .reauth-banner.active {{ display: block; }}
    .reauth-links {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }}
    .reauth-link-btn {{
      display: inline-flex; align-items: center; gap: 5px;
      padding: 5px 11px; border-radius: 8px; font-size: 0.8rem; font-weight: 600;
      background: rgba(212, 168, 83, 0.18); border: 1px solid var(--gold-bright);
      color: var(--gold-bright); text-decoration: none;
    }}
    .reauth-link-btn:hover {{ background: rgba(212, 168, 83, 0.30); text-decoration: none; }}
    .chat-split {{
      display: grid; grid-template-columns: 300px 1fr; gap: 14px; min-height: 470px;
    }}
    @media (max-width: 840px) {{ .chat-split {{ grid-template-columns: 1fr; }} }}
    .spaces-pane, .messages-pane {{
      display: flex; flex-direction: column; border-radius: 14px;
      background: rgba(8, 16, 28, 0.72); border: 1px solid var(--border);
      overflow: hidden; min-height: 440px; max-height: 620px;
    }}
    .spaces-pane-head {{
      padding: 10px 11px; border-bottom: 1px solid var(--border);
      background: rgba(15, 25, 41, 0.88); display: flex; flex-direction: column; gap: 8px;
    }}
    .spaces-pane-head input[type="search"] {{
      width: 100%; background: #08101c; color: var(--text);
      border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px;
      font-size: 0.83rem; font-family: var(--sans);
    }}
    .spaces-pane-head input[type="search"]:focus {{ outline: none; border-color: var(--cyan); }}
    .space-type-tabs {{ display: flex; gap: 6px; }}
    .type-tab {{
      flex: 1; padding: 5px 8px; border-radius: 7px; font-size: 0.75rem; font-weight: 600;
      border: 1px solid var(--border); background: transparent; color: var(--muted);
    }}
    .type-tab.active {{
      border-color: rgba(56, 189, 248, 0.55); background: rgba(56, 189, 248, 0.14); color: var(--cyan);
    }}
    .spaces-list {{
      flex: 1; overflow-y: auto; padding: 8px; display: flex; flex-direction: column; gap: 6px;
    }}
    .space-item {{
      width: 100%; text-align: left; padding: 10px 11px; border-radius: 10px;
      border: 1px solid rgba(212, 168, 83, 0.14); background: rgba(21, 34, 56, 0.45);
      color: var(--text); display: flex; flex-direction: column; gap: 4px;
    }}
    .space-item:hover {{ border-color: rgba(56, 189, 248, 0.45); transform: none; }}
    .space-item.active {{
      border-color: var(--gold-bright); background: rgba(212, 168, 83, 0.14);
    }}
    .space-item-top {{ display: flex; align-items: center; justify-content: space-between; gap: 6px; }}
    .space-item-name {{
      font-weight: 650; font-size: 0.88rem; color: var(--text);
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }}
    .space-unread-dot {{
      width: 8px; height: 8px; border-radius: 50%; background: var(--cyan); flex-shrink: 0;
    }}
    .space-item-meta {{
      display: flex; flex-wrap: wrap; align-items: center; gap: 6px;
      font-size: 0.73rem; color: var(--muted);
    }}
    .messages-head {{
      padding: 11px 14px; border-bottom: 1px solid var(--border);
      background: rgba(15, 25, 41, 0.88);
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
    }}
    .messages-head-title {{ font-weight: 700; font-size: 0.96rem; color: var(--gold-bright); }}
    .messages-head-sub {{ font-size: 0.76rem; color: var(--muted); margin-top: 2px; }}
    .messages-feed {{
      flex: 1; overflow-y: auto; padding: 12px 14px; display: flex; flex-direction: column; gap: 10px;
    }}
    .chat-empty {{
      margin: auto; text-align: center; padding: 26px 18px; color: var(--muted);
      font-size: 0.88rem; max-width: 420px; line-height: 1.5;
    }}
    .msg-card {{
      padding: 10px 13px; border-radius: 12px; max-width: 92%;
      background: rgba(21, 34, 56, 0.78); border: 1px solid rgba(147, 164, 189, 0.18);
      display: flex; flex-direction: column; gap: 5px;
    }}
    .msg-card.outgoing {{
      align-self: flex-end;
      background: linear-gradient(155deg, rgba(212, 168, 83, 0.16), rgba(56, 189, 248, 0.08));
      border-color: rgba(212, 168, 83, 0.42);
    }}
    .msg-meta {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
      font-size: 0.75rem; color: var(--muted);
    }}
    .msg-sender {{ font-weight: 700; color: var(--cyan); }}
    .msg-card.outgoing .msg-sender {{ color: var(--gold-bright); }}
    .msg-body {{
      font-size: 0.9rem; color: var(--text); white-space: pre-wrap; word-break: break-word; line-height: 1.46;
    }}
    .msg-tags {{ display: flex; flex-wrap: wrap; gap: 5px; align-items: center; margin-top: 2px; }}
    .msg-tag {{
      font-size: 0.7rem; padding: 2px 7px; border-radius: 999px;
      background: rgba(8, 16, 28, 0.7); border: 1px solid var(--border); color: var(--muted);
    }}
    .msg-tag.deleted {{ border-color: rgba(248, 113, 113, 0.45); color: #fca5a5; }}
    .msg-reply-btn {{
      padding: 2px 8px; font-size: 0.72rem; border-radius: 6px;
      background: transparent; border: 1px solid var(--border); color: var(--muted);
    }}
    .msg-reply-btn:hover {{ color: var(--cyan); border-color: var(--cyan); transform: none; }}
    .search-result-card {{
      padding: 11px 13px; border-radius: 12px;
      background: rgba(21, 34, 56, 0.76); border: 1px solid rgba(56, 189, 248, 0.28);
      display: flex; flex-direction: column; gap: 6px;
    }}
    .composer-box {{
      border-top: 1px solid var(--border); padding: 11px 13px;
      background: rgba(15, 25, 41, 0.92); display: flex; flex-direction: column; gap: 8px;
    }}
    .composer-target {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px;
      font-size: 0.76rem; color: var(--muted);
    }}
    .composer-box textarea {{
      width: 100%; resize: vertical; min-height: 54px; max-height: 160px;
      background: #08101c; color: var(--text); border: 1px solid var(--border);
      border-radius: 9px; padding: 9px 11px; font-size: 0.9rem; font-family: var(--sans);
    }}
    .composer-box textarea:focus {{ outline: none; border-color: var(--cyan); }}
    .composer-actions {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }}
    .composer-preview {{
      display: none; padding: 9px 11px; border-radius: 9px; font-size: 0.8rem;
      background: rgba(56, 189, 248, 0.08); border: 1px solid rgba(56, 189, 248, 0.35);
      color: #dbeafe; white-space: pre-wrap; word-break: break-word; font-family: var(--mono);
    }}
    .composer-preview.active {{ display: block; }}
    .composer-preview.err {{
      background: rgba(248, 113, 113, 0.10); border-color: rgba(248, 113, 113, 0.45); color: #fecaca;
    }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 26px; }}
  </style>
</head>
<body>
  <a class="skip-link" href="#dashboard-main">Skip to main content</a>
  <div class="wrap">
    <header class="hero">
      <div class="brand">
        <img src="/assets/logo.png" alt="{svc_name} logo" onerror="this.style.display='none'" />
        <div>
          <h1>{svc_name}</h1>
          <div class="sub">{svc_tagline} · v{svc_version} · Sanctuary Status &amp; Hosting</div>
        </div>
      </div>
      <div id="exposure-pill" class="pill"><span class="dot"></span><span id="exposure-label">LOCAL ONLY</span></div>
    </header>

    <main id="dashboard-main" tabindex="-1">

    <div id="mokugyo-loader" class="mokugyo-overlay" role="status" aria-live="polite">
      <div class="mokugyo-stage">
        <span class="mokugyo-ripple"></span>
        <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen mokugyo" />
        <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
      </div>
      <div id="loader-text">Synchronizing sanctuary hosting state…</div>
    </div>

    <div id="lan-auth-banner" class="auth-banner">
      <strong>Intranet Bearer Token Required:</strong> Enter your <code>rsh_...</code> token to manage hosting from this LAN device.
      <div class="btn-row">
        <label class="sr-only" for="lan-token-input">Intranet Bearer Token</label>
        <input id="lan-token-input" type="password" placeholder="rsh_..." autocomplete="off" />
        <button id="btn-save-lan-token" class="primary" type="button">Unlock Session</button>
      </div>
    </div>

    <section class="grid">
      <div class="card">
        <div class="metric-label">Connected Accounts</div>
        <div class="metric-val" id="m-accounts">—</div>
        <div class="metric-note" id="m-default-account">Safe metadata only · zero secrets</div>
      </div>
      <div class="card">
        <div class="metric-label">Privacy Policy Lock</div>
        <div class="metric-val" id="m-privacy">—</div>
        <div class="metric-note" id="m-redaction">Anti-oracle redaction status</div>
      </div>
      <div class="card">
        <div class="metric-label">Vault / Watch Rules</div>
        <div class="metric-val" id="m-vault">—</div>
        <div class="metric-note" id="m-watch">Local SHA-256 FTS5 archive</div>
      </div>
      <div class="card">
        <div class="metric-label">Bearer Authentication</div>
        <div class="metric-val" id="m-auth">—</div>
        <div class="metric-note" id="m-token-preview">Masked preview only</div>
      </div>
    </section>

    <section class="card chat-workspace" id="chat-explorer-section">
      <h2>
        <span>Google Chat Explorer &amp; Vault</span>
        <span class="accounts-header-actions">
          <span class="badge" id="chat-vault-badge">0 spaces · 0 msgs</span>
          <button id="btn-reload-spaces" class="btn-sm" type="button">Reload</button>
          <button id="btn-sync-all" class="primary btn-sm" type="button">Sync All Accounts</button>
        </span>
      </h2>

      <div id="sync-mokugyo-loader" class="mokugyo-overlay" role="status" aria-live="polite" style="margin-bottom:12px;">
        <div class="mokugyo-stage">
          <span class="mokugyo-ripple"></span>
          <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen mokugyo" />
          <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
        </div>
        <div id="sync-mokugyo-text">Syncing Google Chat spaces &amp; messages…</div>
      </div>

      <div id="sync-reauth-banner" class="reauth-banner" role="status" aria-live="polite"></div>

      <div class="chat-toolbar">
        <div class="chat-acct-pills" id="chat-acct-pills" role="group" aria-label="Filter by account">
          <button type="button" class="acct-filter-pill active" data-filter-acct="">All Accounts</button>
        </div>
        <search class="chat-search-wrap">
          <form id="chat-search-form" class="chat-search-form">
            <input id="chat-search-input" type="search" placeholder="Search vaulted messages (FTS5) or regex…" aria-label="Search vaulted Google Chat messages" />
            <label class="regex-toggle"><input id="chat-search-regex" type="checkbox" /> Regex</label>
            <button type="submit" class="btn-sm primary">Search</button>
            <button type="button" id="btn-clear-search" class="btn-sm" style="display:none;">Clear</button>
          </form>
        </search>
      </div>

      <div class="chat-split">
        <aside class="spaces-pane" aria-label="Google Chat spaces and direct messages">
          <div class="spaces-pane-head">
            <input id="space-filter-input" type="search" placeholder="Filter spaces &amp; DMs…" aria-label="Filter spaces by name" />
            <div class="space-type-tabs" id="space-type-tabs" role="group" aria-label="Filter by space type">
              <button type="button" class="type-tab active" data-space-type="">All</button>
              <button type="button" class="type-tab" data-space-type="DIRECT_MESSAGE">DMs</button>
              <button type="button" class="type-tab" data-space-type="SPACE">Spaces</button>
            </div>
          </div>
          <div id="spaces-list" class="spaces-list">
            <div class="chat-empty">Loading vaulted spaces…</div>
          </div>
        </aside>

        <div class="messages-pane">
          <div class="messages-head">
            <div>
              <div class="messages-head-title" id="active-space-title">Select a Space or DM</div>
              <div class="messages-head-sub" id="active-space-sub">Click Sync All Accounts to pull your latest Google Chat spaces and messages into the local vault.</div>
            </div>
            <div class="accounts-header-actions">
              <button type="button" id="btn-sync-space" class="btn-sm" style="display:none;">Sync Space</button>
            </div>
          </div>

          <div id="messages-feed" class="messages-feed">
            <div class="chat-empty">
              Select a conversation on the left to read messages, use the search bar above to run full-text FTS5/regex queries across all accounts, or click <strong>Sync All Accounts</strong> to fetch new messages.
            </div>
          </div>

          <form id="chat-composer-form" class="composer-box">
            <div class="composer-target">
              <span id="composer-target-label">Select a space to compose a message</span>
              <span id="composer-thread-pill" style="display:none;"></span>
            </div>
            <textarea id="composer-text" rows="2" placeholder="Write a Google Chat message… (Ctrl+Enter to preview)" disabled></textarea>
            <div class="composer-actions">
              <span style="font-size:0.75rem;color:var(--muted);">Privacy policy &amp; local-loopback send guard active</span>
              <div class="accounts-header-actions">
                <button type="button" id="btn-preview-send" class="btn-sm" disabled>Preview (Dry Run)</button>
                <button type="submit" id="btn-send-msg" class="primary btn-sm" disabled>Send Message</button>
              </div>
            </div>
            <div id="composer-preview-box" class="composer-preview" role="status" aria-live="polite"></div>
          </form>
        </div>
      </div>
    </section>

    <section class="card accounts-card" id="accounts-section">
      <h2>
        <span>Connected Google Chat Accounts</span>
        <span class="accounts-header-actions">
          <a href="/setup" class="btn-sm" style="display:inline-flex;align-items:center;border:1px solid var(--border);border-radius:8px;background:var(--surface-2);color:var(--text);font-weight:600;text-decoration:none;">Account Setup</a>
          <button id="btn-refresh-accounts" class="btn-sm" type="button">Reload</button>
          <button id="btn-open-connect-modal" class="primary btn-sm" type="button">+ Add Account</button>
        </span>
      </h2>
      <div id="account-job-banner" class="mokugyo-overlay" role="status" aria-live="polite" style="margin-bottom:12px;">
        <div class="mokugyo-stage">
          <span class="mokugyo-ripple"></span>
          <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen mokugyo" />
          <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
        </div>
        <div id="account-job-text">Connecting Google Chat account…</div>
      </div>
      <div id="accounts-list" class="accounts-list">
        <div class="accounts-empty">Loading connected Google Chat accounts…</div>
      </div>
    </section>

    <section class="two-col">
      <div class="card">
        <h2>Exposure &amp; Intranet Control</h2>
        <div class="kv"><span class="k">Hosting Mode</span><span class="v" id="kv-mode">local_only</span></div>
        <div class="kv"><span class="k">Bind Address</span><span class="v" id="kv-bind">127.0.0.1</span></div>
        <div class="kv"><span class="k">Canonical URL</span><span class="v"><a href="{canonical}">{canonical}</a></span></div>
        <div class="kv"><span class="k">LAN Access URLs</span><span class="v" id="kv-lan-urls">Disabled (Local Only)</span></div>
        <div class="kv"><span class="k">Server Manager</span><span class="v"><a href="{sm_url}">{sm_url}</a></span></div>
        <div class="btn-row">
          <button id="btn-toggle-mode" class="primary" type="button">Enable Intranet Access</button>
          <button id="btn-refresh" type="button">Refresh Status</button>
        </div>
      </div>

      <div class="card">
        <h2>Intranet Bearer Token</h2>
        <p style="margin:0 0 10px;color:var(--muted);font-size:0.88rem;">
          Required on all non-loopback API requests when Intranet (LAN) access is enabled.
          Token reveal is restricted strictly to local loopback connections.
        </p>
        <div class="kv"><span class="k">Token Preview</span><span class="v" id="kv-token-preview">Not generated yet</span></div>
        <div class="kv"><span class="k">Config File</span><span class="v" id="kv-config-path">—</span></div>
        <div class="btn-row">
          <button id="btn-reveal" type="button">Reveal Token (Local Only)</button>
          <button id="btn-rotate" type="button">Rotate Token</button>
        </div>
        <div id="revealed-token-box" class="token-box"></div>
      </div>
    </section>

    <section class="card">
      <h2>Multi-Device &amp; Remote MCP Connect Instructions</h2>
      <p style="margin:0 0 10px;color:var(--muted);font-size:0.88rem;">
        Stdio MCP remains the default for local hosts (Antigravity, Hermes, Claude Code, Codex, OpenClaw).
        To connect remote LAN devices or Streamable HTTP MCP clients, enable Intranet Access and run the optional Streamable HTTP server:
      </p>
      <pre class="code" id="connect-snippet"># 1. Enable Intranet (LAN) Access (auto-generates rsh_... Bearer token)
{cli_prog} hosting enable-intranet

# 2. Run Streamable HTTP MCP endpoint for remote LAN clients (Hermes, OpenClaw, Claude, custom scripts)
{cli_prog} hosting serve --mcp-http

# Canonical Dashboard: {canonical}
# Streamable HTTP MCP Path: /mcp</pre>
    </section>
    </main>

    <footer>
      Roshi Sanctuary Hosting · Strictly Local-Only by Default · Controlled via <a href="{sm_url}">Roshi Server Manager</a>
    </footer>
  </div>
  <div id="connect-account-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="connect-modal-title">
    <div class="modal-card">
      <div class="modal-head">
        <h3 id="connect-modal-title">Connect Google Chat Account</h3>
        <button id="btn-close-connect-modal" class="btn-sm" type="button" aria-label="Close">×</button>
      </div>
      <div class="modal-callout">
        <strong>Zero-GCP Web Session (Recommended)</strong> — Works for both <strong>personal @gmail.com</strong> and <strong>Google Workspace</strong> accounts with zero Google Cloud Console setup. Each account gets its own isolated persistent Chrome/Edge profile so multiple Google accounts stay signed in simultaneously with zero manual switching and automatic silent headless refresh.
      </div>
      <form id="connect-account-form">
        <fieldset class="modal-browser-picker" id="connect-browser">
          <legend>Sign-In Browser</legend>
          <div class="modal-browser-grid" id="connect-browser-grid">
            <label class="modal-browser-tile selected">
              <input class="visually-hidden" type="radio" name="connect_browser" value="chrome" checked />
              <span>Google Chrome</span>
              <span class="modal-browser-badge">&#10003; Active</span>
            </label>
          </div>
          <div class="modal-browser-note" id="connect-browser-note" role="status" aria-live="polite">
            Launching isolated profile in your chosen browser.
          </div>
          <div id="modal-live-setup-row" style="display:none;margin-top:8px;">
            <button id="btn-modal-open-remote-debugging" class="btn-sm" type="button">Enable Live Profile (Open Browser Settings)</button>
          </div>
        </fieldset>
        <div class="form-grid">
          <div class="form-field">
            <label for="connect-alias">Account Alias</label>
            <input id="connect-alias" type="text" placeholder="e.g. personal, work" autocomplete="off" />
          </div>
          <div class="form-field">
            <label for="connect-label">Optional Label</label>
            <input id="connect-label" type="text" placeholder="e.g. personal, sangha" autocomplete="off" />
          </div>
        </div>
        <div class="form-field">
          <label for="connect-authuser">Google authuser index (leave 0 for isolated profile)</label>
          <input id="connect-authuser" type="number" min="0" max="20" value="0" />
        </div>
        <label class="form-check">
          <input id="connect-make-default" type="checkbox" />
          <span>Set as default Google Chat account</span>
        </label>

        <div id="modal-mokugyo-loader" class="mokugyo-overlay" role="status" aria-live="polite" style="margin-bottom:12px;">
          <div class="mokugyo-stage">
            <span class="mokugyo-ripple"></span>
            <img class="mokugyo-body" src="/assets/mokugyo.png" alt="Zen mokugyo" />
            <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
          </div>
          <div id="modal-mokugyo-text">Waiting for Google Chat sign-in in Chrome/Edge…</div>
        </div>
        <div id="modal-connect-status" class="modal-status-msg"></div>

        <div class="btn-row" style="justify-content:flex-end;">
          <button id="btn-cancel-connect" type="button">Cancel</button>
          <button id="btn-submit-connect" class="primary" type="submit">Launch Sign-In Window</button>
        </div>
      </form>
    </div>
  </div>
  <div id="toast" class="toast"></div>

  <script>
    let currentState = {initial_json};
    let sessionToken = sessionStorage.getItem("roshi_hosting_bearer") || "";
    let accountsState = {{ accounts: [], default_account: null, webhooks_count: 0, active_job: null, is_loopback_client: true }};
    let accountPollTimer = null;
    let lastNotifiedJobKey = "";

    function esc(s) {{
      return String(s ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }}

    function modeBadgeHtml(mode) {{
      const m = String(mode || "web").toLowerCase();
      if (m === "web") return '<span class="badge badge-web">Web Session</span>';
      if (m === "oauth") return '<span class="badge badge-oauth">OAuth</span>';
      if (m === "service_account") return '<span class="badge badge-sa">Service Account</span>';
      return '<span class="badge">' + esc(m) + '</span>';
    }}

    function renderAccounts(data) {{
      accountsState = data || accountsState;
      const listEl = document.getElementById("accounts-list");
      const accounts = accountsState.accounts || [];
      const canMutate = accountsState.is_loopback_client !== false && currentState.is_loopback_client !== false;

      document.getElementById("m-accounts").textContent = String(accounts.length);
      document.getElementById("m-default-account").textContent = accountsState.default_account
        ? ("Default: " + accountsState.default_account + " · " + String(accountsState.webhooks_count ?? 0) + " webhooks")
        : "Safe metadata only · zero secrets";

      const addBtn = document.getElementById("btn-open-connect-modal");
      addBtn.disabled = !canMutate;
      addBtn.title = canMutate ? "Connect a new Google Chat account" : "Local loopback only";

      if (!accounts.length) {{
        listEl.innerHTML =
          '<div class="accounts-empty">' +
          '<div style="color:var(--text);font-weight:600;margin-bottom:6px;">No Google Chat accounts connected yet</div>' +
          '<div>Use <strong>+ Add Account</strong> for Zero-GCP Web Session sign-in (works for personal @gmail.com &amp; Workspace with isolated Chrome/Edge profiles).</div>' +
          '</div>';
      }} else {{
        listEl.innerHTML = accounts.map((acct) => {{
          const alias = acct.alias || "";
          const email = acct.email || "";
          const isDef = !!acct.is_default;
          const labels = Array.isArray(acct.labels) ? acct.labels : [];
          const labelHtml = labels.length
            ? '<div class="label-pills">' + labels.map((lbl) =>
                '<span class="label-pill">' + esc(lbl) +
                (canMutate
                  ? ' <button type="button" data-acct-act="remove_label" data-alias="' + esc(alias) + '" data-label="' + esc(lbl) + '" title="Remove label">×</button>'
                  : '') +
                '</span>'
              ).join("") + '</div>'
            : '';
          const metaParts = [];
          if (acct.has_browser_profile) metaParts.push("Isolated Chrome/Edge profile");
          if (acct.last_verified_at) metaParts.push("Verified: " + acct.last_verified_at);
          else metaParts.push("Not verified yet");

          const disAttr = canMutate ? "" : ' disabled title="Local loopback only"';
          return (
            '<div class="account-row">' +
              '<div class="account-info">' +
                '<div class="account-title-line">' +
                  '<span class="account-alias">' + esc(alias) + '</span>' +
                  modeBadgeHtml(acct.mode) +
                  (isDef ? '<span class="badge badge-default">DEFAULT</span>' : '') +
                '</div>' +
                (email ? '<div class="account-email">' + esc(email) + '</div>' : '') +
                labelHtml +
                '<div class="account-meta">' + metaParts.map((m) => '<span>' + esc(m) + '</span>').join("") + '</div>' +
              '</div>' +
              '<div class="account-actions">' +
                '<button type="button" class="btn-sm primary" data-acct-act="sync" data-alias="' + esc(alias) + '"' + disAttr + '>Sync</button>' +
                (!isDef ? '<button type="button" class="btn-sm" data-acct-act="set_default" data-alias="' + esc(alias) + '"' + disAttr + '>Make Default</button>' : '') +
                '<button type="button" class="btn-sm" data-acct-act="add_label" data-alias="' + esc(alias) + '"' + disAttr + '>+ Label</button>' +
                '<button type="button" class="btn-sm" data-acct-act="refresh" data-alias="' + esc(alias) + '"' + disAttr + '>Silent Refresh</button>' +
                '<button type="button" class="btn-sm btn-danger" data-acct-act="remove" data-alias="' + esc(alias) + '"' + disAttr + '>Remove</button>' +
              '</div>' +
            '</div>'
          );
        }}).join("");
      }}

      const acctPillsEl = document.getElementById("chat-acct-pills");
      if (acctPillsEl) {{
        const prevAcct = chatState.accountFilter || "";
        const pillsHtml = ['<button type="button" class="acct-filter-pill' + (!prevAcct ? ' active' : '') + '" data-filter-acct="">All Accounts</button>']
          .concat(accounts.map((a) => {{
            const al = a.alias || "";
            const activeCls = prevAcct === al ? " active" : "";
            return '<button type="button" class="acct-filter-pill' + activeCls + '" data-filter-acct="' + esc(al) + '">' + esc(al) + '</button>';
          }}))
          .join("");
        acctPillsEl.innerHTML = pillsHtml;
      }}
      const syncAllBtn = document.getElementById("btn-sync-all");
      if (syncAllBtn) {{
        syncAllBtn.disabled = !canMutate || !accounts.length || chatState.syncRunning;
        syncAllBtn.title = !canMutate ? "Local loopback only" : (!accounts.length ? "Connect an account first" : "Sync spaces & messages");
      }}

      const job = accountsState.active_job;
      const banner = document.getElementById("account-job-banner");
      const bannerText = document.getElementById("account-job-text");
      const modalLoader = document.getElementById("modal-mokugyo-loader");
      const modalText = document.getElementById("modal-mokugyo-text");
      const modalStatus = document.getElementById("modal-connect-status");
      const modalOpen = document.getElementById("connect-account-modal").classList.contains("open");

      if (job && job.status === "running") {{
        bannerText.textContent = job.message || "Working on account…";
        banner.classList.add("active");
        if (modalOpen && job.kind === "connect") {{
          modalText.textContent = job.message || "Waiting for Google Chat sign-in in Chrome/Edge…";
          modalLoader.classList.add("active");
          document.getElementById("btn-submit-connect").disabled = true;
        }}
        scheduleAccountPoll();
      }} else {{
        banner.classList.remove("active");
        modalLoader.classList.remove("active");
        document.getElementById("btn-submit-connect").disabled = false;
        stopAccountPoll();
        if (job && job.job_id && (job.status === "completed" || job.status === "failed")) {{
          const key = job.job_id + ":" + job.status;
          if (key !== lastNotifiedJobKey) {{
            lastNotifiedJobKey = key;
            if (job.status === "completed") {{
              toast(job.message || ("Account " + (job.alias || "") + " ready"));
              if (modalOpen && job.kind === "connect") {{
                modalStatus.className = "modal-status-msg ok";
                modalStatus.textContent = job.message || "Connected!";
                setTimeout(() => closeConnectModal(), 900);
              }}
            }} else {{
              toast(job.message || "Account operation failed");
              if (modalOpen && job.kind === "connect") {{
                modalStatus.className = "modal-status-msg err";
                modalStatus.textContent = job.error || job.message || "Sign-in failed.";
              }}
            }}
          }}
        }}
      }}
    }}

    function scheduleAccountPoll() {{
      if (accountPollTimer) return;
      accountPollTimer = setInterval(() => {{
        loadAccounts({{ quiet: true }});
      }}, 1500);
    }}

    function stopAccountPoll() {{
      if (accountPollTimer) {{
        clearInterval(accountPollTimer);
        accountPollTimer = null;
      }}
    }}

    async function loadAccounts(opts) {{
      const quiet = !!(opts && opts.quiet);
      if (!quiet) showLoader(true, "Loading connected Google Chat accounts…");
      try {{
        const res = await fetch("/api/v1/accounts", {{ headers: authHeaders() }});
        if (res.status === 401) {{
          document.getElementById("lan-auth-banner").style.display = "block";
          return null;
        }}
        if (!res.ok) return null;
        const data = await res.json();
        renderAccounts(data);
        return data;
      }} catch (err) {{
        if (!quiet) toast("Failed to load accounts: " + err.message);
        return null;
      }} finally {{
        if (!quiet) showLoader(false);
      }}
    }}

    let modalBrowsers = [];

    function getModalSelectedBrowser() {{
      const checked = document.querySelector('input[name="connect_browser"]:checked');
      const id = checked ? checked.value : "chrome";
      const found = modalBrowsers.find((b) => b.id === id);
      return {{
        id: id,
        name: found ? found.name : (id === "msedge" ? "Microsoft Edge" : "Google Chrome"),
        live_attach_ready: !!(found && found.live_attach_ready),
      }};
    }}

    function syncModalBrowserUI(saveMsg) {{
      const chosen = getModalSelectedBrowser();
      document.querySelectorAll("#connect-browser-grid .modal-browser-tile").forEach((tile) => {{
        tile.classList.toggle("selected", tile.dataset.browserId === chosen.id);
      }});
      const note = document.getElementById("connect-browser-note");
      if (note) {{
        note.textContent = chosen.live_attach_ready
          ? ("Live " + chosen.name + " profile detected — opens a tab directly inside your signed-in window (click Allow if prompted)" + (saveMsg ? (" · " + saveMsg) : "") + ".")
          : ("Remote debugging isn't enabled in " + chosen.name + " yet. Click Enable Live Profile below to skip typing your password, or launch a dedicated profile." + (saveMsg ? (" · " + saveMsg) : ""));
      }}
      const liveRow = document.getElementById("modal-live-setup-row");
      const liveBtn = document.getElementById("btn-modal-open-remote-debugging");
      if (liveRow) liveRow.style.display = chosen.live_attach_ready ? "none" : "block";
      if (liveBtn && !chosen.live_attach_ready) {{
        liveBtn.textContent = "Open " + (chosen.id === "msedge" ? "edge" : "chrome") + "://inspect/#remote-debugging in " + chosen.name;
      }}
      const btn = document.getElementById("btn-submit-connect");
      if (btn && !btn.disabled) {{
        btn.textContent = chosen.live_attach_ready
          ? ("Sign In in Live " + chosen.name)
          : ("Launch Sign-In in " + chosen.name);
      }}
    }}

    async function loadBrowserOptions() {{
      const grid = document.getElementById("connect-browser-grid");
      if (!grid) return;
      try {{
        const res = await fetch("/api/v1/auth/browsers", {{ headers: authHeaders() }});
        if (!res.ok) return;
        const data = await res.json();
        const browsers = (data.browsers || []).filter((b) => b.supports_web_session);
        modalBrowsers = browsers;
        const pref = data.preferred_browser || (data.effective_browser && data.effective_browser.id) || (browsers[0] && browsers[0].id) || "chrome";
        if (!browsers.length) return;
        grid.innerHTML = browsers.map((b) => {{
          const sel = b.id === pref;
          return (
            '<label class="modal-browser-tile' + (sel ? ' selected' : '') + '" data-browser-id="' + esc(b.id) + '">' +
            '<input class="visually-hidden" type="radio" name="connect_browser" value="' + esc(b.id) + '"' + (sel ? ' checked' : '') + ' />' +
            '<span>' + esc(b.name) + '</span>' +
            '<span class="modal-browser-badge">&#10003; Active</span>' +
            '</label>'
          );
        }}).join("");
        syncModalBrowserUI("");
      }} catch (_err) {{
        // Keep fallback tile
      }}
    }}

    function openConnectModal() {{
      document.getElementById("modal-connect-status").textContent = "";
      document.getElementById("modal-connect-status").className = "modal-status-msg";
      document.getElementById("modal-mokugyo-loader").classList.remove("active");
      document.getElementById("btn-submit-connect").disabled = false;
      loadBrowserOptions();
      document.getElementById("connect-account-modal").classList.add("open");
      document.getElementById("connect-alias").focus();
    }}

    function closeConnectModal() {{
      document.getElementById("connect-account-modal").classList.remove("open");
    }}

    async function runAccountAction(payload, loaderMsg) {{
      showLoader(true, loaderMsg || "Updating account…");
      try {{
        const res = await fetch("/api/v1/accounts/action", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(payload),
        }});
        const data = await res.json();
        if (!res.ok) {{
          toast(data.error || ("Error " + res.status));
          return null;
        }}
        await loadAccounts({{ quiet: true }});
        return data;
      }} catch (err) {{
        toast("Account action failed: " + err.message);
        return null;
      }} finally {{
        showLoader(false);
      }}
    }}

    async function triggerAccountRefresh(alias) {{
      try {{
        const res = await fetch("/api/v1/accounts/refresh", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{ account: alias }}),
        }});
        const data = await res.json();
        if (!res.ok) {{
          toast(data.error || ("Refresh error " + res.status));
          return;
        }}
        toast("Started silent refresh for " + alias);
        await loadAccounts({{ quiet: true }});
      }} catch (err) {{
        toast("Refresh failed: " + err.message);
      }}
    }}

    function showLoader(on, msg) {{
      const el = document.getElementById("mokugyo-loader");
      if (msg) document.getElementById("loader-text").textContent = msg;
      el.classList.toggle("active", !!on);
    }}

    function toast(msg) {{
      const t = document.getElementById("toast");
      t.textContent = msg;
      t.style.display = "block";
      clearTimeout(window.__toastTimer);
      window.__toastTimer = setTimeout(() => {{ t.style.display = "none"; }}, 3600);
    }}

    function authHeaders() {{
      const h = {{"Content-Type": "application/json"}};
      if (sessionToken) h["Authorization"] = "Bearer " + sessionToken;
      return h;
    }}

    function render(data) {{
      currentState = data || currentState;
      const isIntranet = currentState.mode === "intranet";
      const pill = document.getElementById("exposure-pill");
      pill.classList.toggle("intranet", isIntranet);
      document.getElementById("exposure-label").textContent = isIntranet ? "INTRANET (LAN)" : "LOCAL ONLY";

      const svc = currentState.service_status || {{}};
      document.getElementById("m-accounts").textContent = String(svc.accounts_count ?? 0);
      document.getElementById("m-default-account").textContent = svc.default_account
        ? ("Default: " + svc.default_account)
        : "Safe metadata only · zero secrets";
      document.getElementById("m-privacy").textContent = svc.privacy_locked ? "LOCKED" : "UNLOCKED";
      document.getElementById("m-redaction").textContent = svc.redaction_enabled ? "Redaction Active" : "Redaction Off";
      document.getElementById("m-vault").textContent = String(svc.vault_messages_count ?? 0) + " msgs";
      document.getElementById("m-watch").textContent = String(svc.watch_rules_count ?? 0) + " watch rules · " + String(svc.vault_spaces_count ?? 0) + " spaces";
      document.getElementById("m-auth").textContent = currentState.require_auth ? "REQUIRED" : "OPTIONAL";
      document.getElementById("m-token-preview").textContent = currentState.token_preview || "Not generated yet";

      document.getElementById("kv-mode").textContent = currentState.mode;
      document.getElementById("kv-bind").textContent = currentState.bind_host + ":" + currentState.port;
      document.getElementById("kv-token-preview").textContent = currentState.token_preview || "Not generated yet";
      document.getElementById("kv-config-path").textContent = currentState.config_path || "—";

      const lanEl = document.getElementById("kv-lan-urls");
      const lanUrls = currentState.lan_urls || [];
      if (isIntranet && lanUrls.length) {{
        lanEl.textContent = lanUrls.join(" , ");
      }} else if (isIntranet) {{
        lanEl.textContent = "Listening on LAN (no RFC1918 IPv4 detected)";
      }} else {{
        lanEl.textContent = "Disabled (Local Only)";
      }}

      const btn = document.getElementById("btn-toggle-mode");
      btn.textContent = isIntranet ? "Switch to Local Only" : "Enable Intranet Access";
      btn.classList.toggle("local-switch", isIntranet);

      const revealBtn = document.getElementById("btn-reveal");
      revealBtn.disabled = !currentState.is_loopback_client || !currentState.token_configured;

      const mcpPort = currentState.mcp_http_port || {DEFAULT_MCP_HTTP_PORT};
      const lanHint = lanUrls.length
        ? ("# LAN Streamable HTTP MCP: http://" + (currentState.lan_ips[0] || "<lan-ip>") + ":" + mcpPort + "/mcp")
        : ("# Streamable HTTP MCP port: " + mcpPort + " (path: /mcp)");
      document.getElementById("connect-snippet").textContent =
        "# 1. Enable Intranet (LAN) Access (auto-generates rsh_... Bearer token)\\n" +
        "{cli_prog} hosting enable-intranet\\n\\n" +
        "# 2. Run Streamable HTTP MCP endpoint for remote LAN clients (Hermes, OpenClaw, Claude, Codex)\\n" +
        "{cli_prog} hosting serve --mcp-http --mcp-port " + mcpPort + "\\n\\n" +
        "# Canonical Dashboard: {canonical}\\n" + lanHint;
    }}

    async function refreshStatus() {{
      showLoader(true, "Refreshing sanctuary status…");
      try {{
        const res = await fetch("/api/v1/hosting", {{ headers: authHeaders() }});
        if (res.status === 401) {{
          document.getElementById("lan-auth-banner").style.display = "block";
          toast("Bearer token required on LAN");
          return;
        }}
        document.getElementById("lan-auth-banner").style.display = "none";
        const data = await res.json();
        render(data);
      }} catch (err) {{
        toast("Refresh failed: " + err.message);
      }} finally {{
        showLoader(false);
      }}
    }}

    async function postHosting(payload, label) {{
      showLoader(true, label);
      try {{
        const res = await fetch("/api/v1/hosting", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(payload),
        }});
        const data = await res.json();
        if (res.status === 401) {{
          document.getElementById("lan-auth-banner").style.display = "block";
          toast("Unauthorized: enter Bearer token");
          return null;
        }}
        if (!res.ok) {{
          toast(data.error || ("Error " + res.status));
          return null;
        }}
        if (data.hosting) render(data.hosting);
        return data;
      }} catch (err) {{
        toast("Request failed: " + err.message);
        return null;
      }} finally {{
        showLoader(false);
      }}
    }}

    document.getElementById("btn-toggle-mode").addEventListener("click", async () => {{
      const next = currentState.mode === "intranet" ? "disable_intranet" : "enable_intranet";
      const res = await postHosting({{ action: next, require_auth: true }}, "Updating hosting exposure…");
      if (res) toast(next === "enable_intranet" ? "Intranet (LAN) Access enabled" : "Switched to Local Only");
    }});

    document.getElementById("btn-refresh").addEventListener("click", refreshStatus);

    document.getElementById("btn-reveal").addEventListener("click", async () => {{
      const res = await postHosting({{ action: "reveal_token" }}, "Revealing local token…");
      if (res && res.bearer_token) {{
        const box = document.getElementById("revealed-token-box");
        box.textContent = "Bearer Token: " + res.bearer_token;
        box.style.display = "block";
        toast("Token revealed locally (never transmitted in status)");
      }}
    }});

    document.getElementById("btn-rotate").addEventListener("click", async () => {{
      const res = await postHosting({{ action: "rotate_token" }}, "Rotating Bearer token…");
      if (res) {{
        document.getElementById("revealed-token-box").style.display = "none";
        toast("Bearer token rotated (" + (res.hosting?.token_preview || "updated") + ")");
      }}
    }});

    document.getElementById("btn-save-lan-token").addEventListener("click", () => {{
      const v = document.getElementById("lan-token-input").value.trim();
      if (!v) return;
      sessionToken = v;
      sessionStorage.setItem("roshi_hosting_bearer", v);
      refreshStatus();
      loadAccounts({{ quiet: true }});
    }});

    document.getElementById("btn-open-connect-modal").addEventListener("click", openConnectModal);
    document.getElementById("btn-close-connect-modal").addEventListener("click", closeConnectModal);
    document.getElementById("btn-cancel-connect").addEventListener("click", closeConnectModal);
    document.getElementById("btn-refresh-accounts").addEventListener("click", () => loadAccounts({{ quiet: false }}));
    document.getElementById("connect-account-modal").addEventListener("click", (ev) => {{
      if (ev.target && ev.target.id === "connect-account-modal") closeConnectModal();
    }});

    document.getElementById("connect-browser-grid").addEventListener("change", async (ev) => {{
      const radio = ev.target.closest('input[name="connect_browser"]');
      if (!radio) return;
      syncModalBrowserUI("Saving default…");
      try {{
        const res = await fetch("/api/v1/auth/browser", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{ browser: radio.value }}),
        }});
        syncModalBrowserUI(res.ok ? "Saved as default" : "");
      }} catch (_err) {{
        syncModalBrowserUI("");
      }}
    }});

    const btnModalLive = document.getElementById("btn-modal-open-remote-debugging");
    if (btnModalLive) {{
      btnModalLive.addEventListener("click", async () => {{
        const chosen = getModalSelectedBrowser();
        const note = document.getElementById("connect-browser-note");
        if (note) note.textContent = "Opening remote debugging settings in " + chosen.name + "…";
        try {{
          const res = await fetch("/api/v1/auth/open-remote-debugging", {{
            method: "POST",
            headers: authHeaders(),
            body: JSON.stringify({{ browser: chosen.id }}),
          }});
          const data = await res.json();
          if (res.ok && !data.error) {{
            if (note) note.textContent = "Opened " + data.inspect_url + " in " + data.browser_name + ". Check 'Allow remote debugging', then reopen or wait 2s…";
            setTimeout(() => loadBrowserOptions(), 2500);
            setTimeout(() => loadBrowserOptions(), 5500);
          }} else if (note) {{
            note.textContent = data.error || "Could not open browser settings.";
          }}
        }} catch (err) {{
          if (note) note.textContent = "Request failed: " + err.message;
        }}
      }});
    }}

    document.getElementById("connect-account-form").addEventListener("submit", async (ev) => {{
      ev.preventDefault();
      const alias = document.getElementById("connect-alias").value.trim();
      const label = document.getElementById("connect-label").value.trim();
      const chosenBrowser = getModalSelectedBrowser();
      const browser = chosenBrowser.id;
      const browserLabel = chosenBrowser.name;
      const authuser = parseInt(document.getElementById("connect-authuser").value || "0", 10) || 0;
      const makeDefault = document.getElementById("connect-make-default").checked;
      const modalStatus = document.getElementById("modal-connect-status");
      const modalLoader = document.getElementById("modal-mokugyo-loader");
      const modalText = document.getElementById("modal-mokugyo-text");

      modalStatus.textContent = "";
      modalStatus.className = "modal-status-msg";
      modalText.textContent = "Launching " + browserLabel + " for Google Chat sign-in…";
      modalLoader.classList.add("active");
      document.getElementById("btn-submit-connect").disabled = true;

      try {{
        const res = await fetch("/api/v1/accounts/connect", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{
            alias: alias,
            mode: "web",
            browser: browser,
            label: label,
            authuser: authuser,
            make_default: makeDefault,
          }}),
        }});
        const data = await res.json();
        if (!res.ok) {{
          modalLoader.classList.remove("active");
          document.getElementById("btn-submit-connect").disabled = false;
          modalStatus.className = "modal-status-msg err";
          modalStatus.textContent = data.error || ("Connect failed (" + res.status + ")");
          return;
        }}
        toast((data.browser_name || browserLabel) + " sign-in window launched for " + (data.alias || alias || "account"));
        scheduleAccountPoll();
        await loadAccounts({{ quiet: true }});
      }} catch (err) {{
        modalLoader.classList.remove("active");
        document.getElementById("btn-submit-connect").disabled = false;
        modalStatus.className = "modal-status-msg err";
        modalStatus.textContent = "Request failed: " + err.message;
      }}
    }});

    document.getElementById("accounts-list").addEventListener("click", async (ev) => {{
      const btn = ev.target.closest("button[data-acct-act]");
      if (!btn || btn.disabled) return;
      const act = btn.getAttribute("data-acct-act");
      const alias = btn.getAttribute("data-alias");
      if (!alias) return;

      if (act === "set_default") {{
        const res = await runAccountAction({{ action: "set_default", account: alias }}, "Setting default account…");
        if (res) toast("Default account set to " + alias);
      }} else if (act === "add_label") {{
        const lbl = window.prompt("Add label for " + alias + " (e.g. personal, work):");
        if (lbl && lbl.trim()) {{
          const res = await runAccountAction({{ action: "add_label", account: alias, label: lbl.trim() }}, "Adding label…");
          if (res) toast("Added label '" + lbl.trim() + "' to " + alias);
        }}
      }} else if (act === "remove_label") {{
        const lbl = btn.getAttribute("data-label") || "";
        if (lbl) {{
          const res = await runAccountAction({{ action: "remove_label", account: alias, label: lbl }}, "Removing label…");
          if (res) toast("Removed label '" + lbl + "'");
        }}
      }} else if (act === "sync") {{
        await triggerChatSync({{ account: alias, all_accounts: false }});
      }} else if (act === "refresh") {{
        await triggerAccountRefresh(alias);
      }} else if (act === "remove") {{
        const ok = window.confirm("Disconnect account '" + alias + "'? Local vaulted messages will NOT be deleted.");
        if (ok) {{
          const res = await runAccountAction({{ action: "remove", account: alias }}, "Disconnecting account…");
          if (res) toast("Disconnected " + alias + " (vault preserved)");
        }}
      }}
    }});

    // ------------------------------------------------------------------
    // Sanctuary Google Chat Explorer (Spaces, Messages, FTS5 Search, Sync & Send)
    // ------------------------------------------------------------------
    const chatState = {{
      accountFilter: "",
      spaceTypeFilter: "",
      spaceNameFilter: "",
      spaces: [],
      selectedSpace: null,
      replyThreadId: "",
      searchActive: false,
      lastSearchQuery: "",
      syncRunning: false,
      syncPollTimer: null,
      lastSyncNotifiedKey: "",
    }};

    function canMutateChat() {{
      return accountsState.is_loopback_client !== false && currentState.is_loopback_client !== false;
    }}

    function updateComposerState() {{
      const sp = chatState.selectedSpace;
      const canSend = !!sp && canMutateChat();
      const ta = document.getElementById("composer-text");
      const btnPrev = document.getElementById("btn-preview-send");
      const btnSend = document.getElementById("btn-send-msg");
      const targetLbl = document.getElementById("composer-target-label");
      const threadPill = document.getElementById("composer-thread-pill");
      const syncSpaceBtn = document.getElementById("btn-sync-space");

      if (ta) ta.disabled = !canSend;
      if (btnPrev) btnPrev.disabled = !canSend;
      if (btnSend) btnSend.disabled = !canSend;
      if (syncSpaceBtn) {{
        syncSpaceBtn.style.display = sp ? "inline-flex" : "none";
        syncSpaceBtn.disabled = !canMutateChat() || chatState.syncRunning;
      }}
      if (targetLbl) {{
        targetLbl.textContent = sp
          ? ("Composing to " + (sp.display_name || sp.space_id) + " (" + sp.account + ")")
          : "Select a space to compose a message";
      }}
      if (threadPill) {{
        if (sp && chatState.replyThreadId) {{
          threadPill.style.display = "inline-flex";
          threadPill.innerHTML =
            '<span class="label-pill">Replying in thread ' + esc(chatState.replyThreadId.slice(-12)) +
            ' <button type="button" id="btn-clear-reply-thread" title="Clear thread reply">×</button></span>';
        }} else {{
          threadPill.style.display = "none";
          threadPill.innerHTML = "";
        }}
      }}
    }}

    function renderSyncJobState(job) {{
      const loader = document.getElementById("sync-mokugyo-loader");
      const loaderText = document.getElementById("sync-mokugyo-text");
      const reauthEl = document.getElementById("sync-reauth-banner");
      const syncAllBtn = document.getElementById("btn-sync-all");

      chatState.syncRunning = !!(job && job.status === "running");
      if (syncAllBtn) {{
        const hasAccts = (accountsState.accounts || []).length > 0;
        syncAllBtn.disabled = !canMutateChat() || !hasAccts || chatState.syncRunning;
      }}
      updateComposerState();

      if (chatState.syncRunning) {{
        if (loaderText) loaderText.textContent = job.message || "Syncing Google Chat spaces & messages…";
        if (loader) loader.classList.add("active");
        scheduleSyncPoll();
      }} else {{
        if (loader) loader.classList.remove("active");
        stopSyncPoll();
        if (job && job.job_id && (job.status === "completed" || job.status === "failed")) {{
          const key = job.job_id + ":" + job.status;
          if (key !== chatState.lastSyncNotifiedKey) {{
            chatState.lastSyncNotifiedKey = key;
            toast(job.message || (job.status === "completed" ? "Sync complete" : "Sync failed"));
            refreshStatus();
            loadSpaces({{ quiet: true }});
            if (chatState.selectedSpace && !chatState.searchActive) {{
              loadSpaceMessages(chatState.selectedSpace);
            }}
          }}
        }}
      }}

      if (reauthEl) {{
        const reauth = (job && Array.isArray(job.reauth_accounts)) ? job.reauth_accounts : [];
        if (reauth.length) {{
          reauthEl.classList.add("active");
          reauthEl.innerHTML =
            '<div><strong>Session reconnect needed:</strong> Google rotated cookies for ' +
            esc(reauth.join(", ")) +
            '. Reconnect in ~5 seconds inside your live browser profile:</div>' +
            '<div class="reauth-links">' +
            reauth.map((al) =>
              '<a class="reauth-link-btn" href="/setup?reason=reauth&amp;account=' + encodeURIComponent(al) + '">Reconnect ' + esc(al) + '</a>'
            ).join("") +
            '</div>';
        }} else {{
          reauthEl.classList.remove("active");
          reauthEl.innerHTML = "";
        }}
      }}
    }}

    function scheduleSyncPoll() {{
      if (chatState.syncPollTimer) return;
      chatState.syncPollTimer = setInterval(pollSyncStatus, 1500);
    }}

    function stopSyncPoll() {{
      if (chatState.syncPollTimer) {{
        clearInterval(chatState.syncPollTimer);
        chatState.syncPollTimer = null;
      }}
    }}

    async function pollSyncStatus() {{
      try {{
        const res = await fetch("/api/v1/sync/status", {{ headers: authHeaders() }});
        if (!res.ok) return;
        const data = await res.json();
        renderSyncJobState(data.sync_job || null);
      }} catch (_err) {{
        // Ignore transient poll error
      }}
    }}

    async function triggerChatSync(opts) {{
      if (!canMutateChat()) {{
        toast("Sync can only be started from local loopback.");
        return;
      }}
      const payload = {{
        account: (opts && opts.account) || "",
        space: (opts && opts.space) || "",
        all_accounts: !!(opts && opts.all_accounts),
        max_messages: 100,
      }};
      try {{
        const res = await fetch("/api/v1/sync", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(payload),
        }});
        const data = await res.json();
        if (!res.ok) {{
          toast(data.error || ("Sync failed (" + res.status + ")"));
          return;
        }}
        renderSyncJobState(data.job || null);
      }} catch (err) {{
        toast("Sync request failed: " + err.message);
      }}
    }}

    function renderSpacesList() {{
      const listEl = document.getElementById("spaces-list");
      if (!listEl) return;
      const spaces = chatState.spaces || [];
      if (!spaces.length) {{
        listEl.innerHTML =
          '<div class="chat-empty">' +
          '<div>No vaulted spaces match the current filter.</div>' +
          '<div style="margin-top:6px;">Click <strong>Sync All Accounts</strong> above to pull your Google Chat conversations locally.</div>' +
          '</div>';
        return;
      }}
      const selKey = chatState.selectedSpace
        ? (chatState.selectedSpace.account + "::" + chatState.selectedSpace.space_id)
        : "";
      listEl.innerHTML = spaces.map((sp) => {{
        const key = (sp.account || "") + "::" + (sp.space_id || "");
        const activeCls = key === selKey ? " active" : "";
        const typeLabel = (sp.space_type || "").toUpperCase() === "DIRECT_MESSAGE" ? "DM" : "SPACE";
        const ts = sp.last_message_at ? String(sp.last_message_at).replace("T", " ").slice(0, 16) : "";
        return (
          '<button type="button" class="space-item' + activeCls + '" data-space-id="' + esc(sp.space_id) + '" data-space-acct="' + esc(sp.account) + '">' +
            '<span class="space-item-top">' +
              '<span class="space-item-name">' + esc(sp.display_name || sp.space_id) + '</span>' +
              (sp.unread ? '<span class="space-unread-dot" title="Unread"></span>' : '') +
            '</span>' +
            '<span class="space-item-meta">' +
              '<span class="badge">' + esc(typeLabel) + '</span>' +
              '<span>' + esc(sp.account) + '</span>' +
              '<span>' + esc(String(sp.message_count ?? 0)) + ' msgs</span>' +
              (ts ? '<span>' + esc(ts) + '</span>' : '') +
            '</span>' +
          '</button>'
        );
      }}).join("");
    }}

    async function loadSpaces(opts) {{
      const params = new URLSearchParams();
      if (chatState.accountFilter) params.set("account", chatState.accountFilter);
      if (chatState.spaceTypeFilter) params.set("space_type", chatState.spaceTypeFilter);
      if (chatState.spaceNameFilter) params.set("search", chatState.spaceNameFilter);
      params.set("limit", "200");
      try {{
        const res = await fetch("/api/v1/spaces?" + params.toString(), {{ headers: authHeaders() }});
        if (res.status === 401) {{
          document.getElementById("lan-auth-banner").style.display = "block";
          return;
        }}
        if (!res.ok) return;
        const data = await res.json();
        chatState.spaces = Array.isArray(data.spaces) ? data.spaces : [];
        const vs = data.vault_stats || {{}};
        const badge = document.getElementById("chat-vault-badge");
        if (badge) {{
          badge.textContent = String(vs.spaces ?? chatState.spaces.length) + " spaces · " + String(vs.messages ?? 0) + " msgs";
        }}
        if (vs.messages !== undefined) {{
          const mv = document.getElementById("m-vault");
          if (mv) mv.textContent = String(vs.messages) + " msgs";
        }}
        if (data.sync_job) renderSyncJobState(data.sync_job);
        renderSpacesList();
        if (!chatState.selectedSpace && chatState.spaces.length && !(opts && opts.noAutoSelect)) {{
          selectSpace(chatState.spaces[0]);
        }}
      }} catch (err) {{
        if (!(opts && opts.quiet)) toast("Failed to load spaces: " + err.message);
      }}
    }}

    function renderMessageCardHtml(m) {{
      const outgoingCls = m.is_outgoing ? " outgoing" : "";
      const sender = m.sender_name || m.sender_email || (m.is_outgoing ? "You" : "Unknown");
      const ts = m.timestamp ? String(m.timestamp).replace("T", " ").slice(0, 19) : (m.create_time || "");
      const tags = [];
      if (Array.isArray(m.edit_history) && m.edit_history.length) {{
        tags.push('<span class="msg-tag">Edited (' + m.edit_history.length + ')</span>');
      }}
      if (m.deleted_remotely_at) {{
        tags.push('<span class="msg-tag deleted">Deleted remotely · preserved in vault</span>');
      }}
      if (Array.isArray(m.attachments) && m.attachments.length) {{
        m.attachments.forEach((att) => {{
          const nm = att.content_name || att.name || "Attachment";
          tags.push('<span class="msg-tag">📎 ' + esc(nm) + '</span>');
        }});
      }}
      if (Array.isArray(m.reactions) && m.reactions.length) {{
        m.reactions.forEach((rx) => {{
          const emo = rx.emoji || rx.unicode || "👍";
          const cnt = rx.count || 1;
          tags.push('<span class="msg-tag">' + esc(emo) + ' ' + esc(String(cnt)) + '</span>');
        }});
      }}
      if (m.thread_id) {{
        tags.push(
          '<button type="button" class="msg-reply-btn" data-reply-thread="' + esc(m.thread_id) + '">Reply in thread</button>'
        );
      }}
      return (
        '<article class="msg-card' + outgoingCls + '">' +
          '<div class="msg-meta">' +
            '<span class="msg-sender">' + esc(sender) + '</span>' +
            '<span>' + esc(ts) + '</span>' +
          '</div>' +
          '<div class="msg-body">' + esc(m.text || "(no text)") + '</div>' +
          (tags.length ? '<div class="msg-tags">' + tags.join("") + '</div>' : '') +
        '</article>'
      );
    }}

    async function loadSpaceMessages(sp) {{
      if (!sp) return;
      const feed = document.getElementById("messages-feed");
      const titleEl = document.getElementById("active-space-title");
      const subEl = document.getElementById("active-space-sub");
      if (titleEl) titleEl.textContent = sp.display_name || sp.space_id;
      if (subEl) subEl.textContent = sp.account + " · " + (sp.space_type || "SPACE") + " · Loading messages…";
      try {{
        const params = new URLSearchParams({{
          space: sp.space_id,
          account: sp.account || "",
          limit: "150",
          ascending: "1",
        }});
        const res = await fetch("/api/v1/messages?" + params.toString(), {{ headers: authHeaders() }});
        const data = await res.json();
        if (!res.ok) {{
          if (feed) feed.innerHTML = '<div class="chat-empty">' + esc(data.error || ("Error " + res.status)) + '</div>';
          return;
        }}
        const msgs = Array.isArray(data.messages) ? data.messages : [];
        const priv = data.privacy || {{}};
        const subParts = [sp.account, sp.space_type || "SPACE", msgs.length + " messages"];
        if (priv.redactionsApplied) subParts.push(priv.redactionsApplied + " redactions applied");
        if (priv.ignoredMessagesOmitted) subParts.push(priv.ignoredMessagesOmitted + " ignored omitted");
        if (subEl) subEl.textContent = subParts.join(" · ");

        if (!msgs.length) {{
          if (feed) {{
            feed.innerHTML =
              '<div class="chat-empty">No vaulted messages in this space yet. Click <strong>Sync Space</strong> above to pull recent history.</div>';
          }}
          return;
        }}
        if (feed) {{
          feed.innerHTML = msgs.map(renderMessageCardHtml).join("");
          feed.scrollTop = feed.scrollHeight;
        }}
      }} catch (err) {{
        if (feed) feed.innerHTML = '<div class="chat-empty">Failed to load messages: ' + esc(err.message) + '</div>';
      }}
    }}

    function selectSpace(sp) {{
      chatState.selectedSpace = sp;
      chatState.replyThreadId = "";
      chatState.searchActive = false;
      const clearBtn = document.getElementById("btn-clear-search");
      if (clearBtn) clearBtn.style.display = "none";
      const prevBox = document.getElementById("composer-preview-box");
      if (prevBox) {{ prevBox.className = "composer-preview"; prevBox.textContent = ""; }}
      renderSpacesList();
      updateComposerState();
      loadSpaceMessages(sp);
    }}

    async function runVaultSearch(query, useRegex) {{
      const q = (query || "").trim();
      if (!q) {{
        clearVaultSearch();
        return;
      }}
      chatState.searchActive = true;
      chatState.lastSearchQuery = q;
      const clearBtn = document.getElementById("btn-clear-search");
      if (clearBtn) clearBtn.style.display = "inline-flex";
      const titleEl = document.getElementById("active-space-title");
      const subEl = document.getElementById("active-space-sub");
      const feed = document.getElementById("messages-feed");
      if (titleEl) titleEl.textContent = 'Search Results: "' + q + '"';
      if (subEl) subEl.textContent = "Searching local SHA-256 FTS5 vault" + (useRegex ? " (regex)" : "") + "…";
      try {{
        const params = new URLSearchParams({{ q: q, limit: "80" }});
        if (chatState.accountFilter) params.set("account", chatState.accountFilter);
        if (useRegex) params.set("regex", "1");
        const res = await fetch("/api/v1/search?" + params.toString(), {{ headers: authHeaders() }});
        const data = await res.json();
        if (!res.ok) {{
          if (feed) feed.innerHTML = '<div class="chat-empty">' + esc(data.error || ("Search error " + res.status)) + '</div>';
          return;
        }}
        const results = Array.isArray(data.results) ? data.results : [];
        if (subEl) {{
          subEl.textContent = results.length + " matching message(s)" + (chatState.accountFilter ? (" in " + chatState.accountFilter) : " across all accounts");
        }}
        if (!results.length) {{
          if (feed) feed.innerHTML = '<div class="chat-empty">No vaulted messages matched "' + esc(q) + '".</div>';
          return;
        }}
        if (feed) {{
          feed.innerHTML = results.map((m) => {{
            const sender = m.sender_name || m.sender_email || "Unknown";
            const ts = m.timestamp ? String(m.timestamp).replace("T", " ").slice(0, 19) : "";
            return (
              '<article class="search-result-card">' +
                '<div class="msg-meta">' +
                  '<span><strong style="color:var(--gold-bright);">' + esc(m.space_name || m.space_id) + '</strong> · ' + esc(m.account) + ' · <span class="msg-sender">' + esc(sender) + '</span></span>' +
                  '<span>' + esc(ts) + '</span>' +
                '</div>' +
                '<div class="msg-body">' + esc(m.text || "") + '</div>' +
                '<div><button type="button" class="btn-sm" data-jump-space="' + esc(m.space_id) + '" data-jump-account="' + esc(m.account) + '">Open Space →</button></div>' +
              '</article>'
            );
          }}).join("");
        }}
      }} catch (err) {{
        if (feed) feed.innerHTML = '<div class="chat-empty">Search failed: ' + esc(err.message) + '</div>';
      }}
    }}

    function clearVaultSearch() {{
      chatState.searchActive = false;
      chatState.lastSearchQuery = "";
      const inp = document.getElementById("chat-search-input");
      if (inp) inp.value = "";
      const clearBtn = document.getElementById("btn-clear-search");
      if (clearBtn) clearBtn.style.display = "none";
      if (chatState.selectedSpace) {{
        loadSpaceMessages(chatState.selectedSpace);
      }} else {{
        const titleEl = document.getElementById("active-space-title");
        const subEl = document.getElementById("active-space-sub");
        if (titleEl) titleEl.textContent = "Select a Space or DM";
        if (subEl) subEl.textContent = "Choose a conversation on the left or sync accounts above.";
      }}
    }}

    async function sendOrPreviewMessage(dryRun) {{
      const sp = chatState.selectedSpace;
      const ta = document.getElementById("composer-text");
      const prevBox = document.getElementById("composer-preview-box");
      if (!sp || !ta) return;
      const text = ta.value.trim();
      if (!text) {{
        toast("Enter a message first.");
        ta.focus();
        return;
      }}
      if (!dryRun) {{
        const ok = window.confirm(
          "Send this message to '" + (sp.display_name || sp.space_id) + "' (" + sp.account + ")?\\n\\n" + text
        );
        if (!ok) return;
      }}
      const btnPrev = document.getElementById("btn-preview-send");
      const btnSend = document.getElementById("btn-send-msg");
      if (btnPrev) btnPrev.disabled = true;
      if (btnSend) btnSend.disabled = true;
      try {{
        const res = await fetch("/api/v1/messages/send", {{
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({{
            space: sp.space_id,
            account: sp.account,
            text: text,
            thread_name: chatState.replyThreadId || "",
            dry_run: !!dryRun,
          }}),
        }});
        const data = await res.json();
        if (!res.ok) {{
          if (prevBox) {{
            prevBox.className = "composer-preview active err";
            prevBox.textContent = data.error || ("Send error " + res.status);
          }}
          toast(data.error || ("Send failed (" + res.status + ")"));
          return;
        }}
        if (dryRun) {{
          if (prevBox) {{
            prevBox.className = "composer-preview active";
            prevBox.textContent =
              "DRY-RUN PREVIEW (not sent yet)\\n" +
              "Account: " + (data.account || sp.account) + " (" + (data.mode || "web") + ")\\n" +
              "Space:   " + (data.space_id || sp.space_id) + "\\n" +
              (data.thread_name ? ("Thread:  " + data.thread_name + "\\n") : "") +
              "Text:    " + ((data.payload && data.payload.text) || data.text || text);
          }}
        }} else {{
          ta.value = "";
          chatState.replyThreadId = "";
          if (prevBox) {{
            prevBox.className = "composer-preview active";
            prevBox.textContent = "Sent to " + (sp.display_name || sp.space_id) + " (" + (data.mode || "web") + ") and archived in local vault.";
          }}
          toast("Message sent to " + (sp.display_name || sp.space_id));
          await loadSpaceMessages(sp);
          await loadSpaces({{ quiet: true, noAutoSelect: true }});
        }}
      }} catch (err) {{
        if (prevBox) {{
          prevBox.className = "composer-preview active err";
          prevBox.textContent = "Request failed: " + err.message;
        }}
        toast("Send failed: " + err.message);
      }} finally {{
        updateComposerState();
      }}
    }}

    document.getElementById("btn-sync-all").addEventListener("click", () => {{
      triggerChatSync({{ account: chatState.accountFilter || "", all_accounts: !chatState.accountFilter }});
    }});
    document.getElementById("btn-reload-spaces").addEventListener("click", () => loadSpaces({{ quiet: false }}));
    document.getElementById("btn-sync-space").addEventListener("click", () => {{
      if (chatState.selectedSpace) {{
        triggerChatSync({{
          account: chatState.selectedSpace.account,
          space: chatState.selectedSpace.space_id,
          all_accounts: false,
        }});
      }}
    }});

    document.getElementById("chat-acct-pills").addEventListener("click", (ev) => {{
      const pill = ev.target.closest("button[data-filter-acct]");
      if (!pill) return;
      chatState.accountFilter = pill.getAttribute("data-filter-acct") || "";
      document.querySelectorAll("#chat-acct-pills .acct-filter-pill").forEach((el) => {{
        el.classList.toggle("active", (el.getAttribute("data-filter-acct") || "") === chatState.accountFilter);
      }});
      loadSpaces({{ quiet: true, noAutoSelect: true }});
      if (chatState.searchActive && chatState.lastSearchQuery) {{
        runVaultSearch(chatState.lastSearchQuery, document.getElementById("chat-search-regex").checked);
      }}
    }});

    document.getElementById("space-type-tabs").addEventListener("click", (ev) => {{
      const tab = ev.target.closest("button[data-space-type]");
      if (!tab) return;
      chatState.spaceTypeFilter = tab.getAttribute("data-space-type") || "";
      document.querySelectorAll("#space-type-tabs .type-tab").forEach((el) => {{
        el.classList.toggle("active", (el.getAttribute("data-space-type") || "") === chatState.spaceTypeFilter);
      }});
      loadSpaces({{ quiet: true, noAutoSelect: true }});
    }});

    let spaceFilterTimer = null;
    document.getElementById("space-filter-input").addEventListener("input", (ev) => {{
      chatState.spaceNameFilter = (ev.target.value || "").trim();
      clearTimeout(spaceFilterTimer);
      spaceFilterTimer = setTimeout(() => loadSpaces({{ quiet: true, noAutoSelect: true }}), 180);
    }});

    document.getElementById("spaces-list").addEventListener("click", (ev) => {{
      const btn = ev.target.closest("button[data-space-id]");
      if (!btn) return;
      const sid = btn.getAttribute("data-space-id");
      const acct = btn.getAttribute("data-space-acct");
      const sp = chatState.spaces.find((s) => s.space_id === sid && s.account === acct);
      if (sp) selectSpace(sp);
    }});

    document.getElementById("messages-feed").addEventListener("click", (ev) => {{
      const jumpBtn = ev.target.closest("button[data-jump-space]");
      if (jumpBtn) {{
        const sid = jumpBtn.getAttribute("data-jump-space");
        const acct = jumpBtn.getAttribute("data-jump-account");
        const found = chatState.spaces.find((s) => s.space_id === sid && s.account === acct) || {{
          space_id: sid,
          account: acct,
          display_name: sid,
          space_type: "SPACE",
        }};
        selectSpace(found);
        return;
      }}
      const replyBtn = ev.target.closest("button[data-reply-thread]");
      if (replyBtn) {{
        chatState.replyThreadId = replyBtn.getAttribute("data-reply-thread") || "";
        updateComposerState();
        const ta = document.getElementById("composer-text");
        if (ta) ta.focus();
      }}
    }});

    document.getElementById("composer-thread-pill").addEventListener("click", (ev) => {{
      if (ev.target && ev.target.id === "btn-clear-reply-thread") {{
        chatState.replyThreadId = "";
        updateComposerState();
      }}
    }});

    document.getElementById("chat-search-form").addEventListener("submit", (ev) => {{
      ev.preventDefault();
      const q = document.getElementById("chat-search-input").value;
      const useRegex = document.getElementById("chat-search-regex").checked;
      runVaultSearch(q, useRegex);
    }});
    document.getElementById("btn-clear-search").addEventListener("click", clearVaultSearch);

    document.getElementById("btn-preview-send").addEventListener("click", () => sendOrPreviewMessage(true));
    document.getElementById("chat-composer-form").addEventListener("submit", (ev) => {{
      ev.preventDefault();
      sendOrPreviewMessage(false);
    }});
    document.getElementById("composer-text").addEventListener("keydown", (ev) => {{
      if (ev.isComposing || ev.keyCode === 229) return;
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {{
        ev.preventDefault();
        sendOrPreviewMessage(true);
      }}
    }});

    function syncDashboardDocumentLocale() {{
      try {{
        const sp = new URLSearchParams(window.location.search).get("lang");
        const raw = sp || (navigator.languages && navigator.languages[0]) || navigator.language || "en";
        const loc = (typeof Intl !== "undefined" && Intl.Locale) ? new Intl.Locale(raw) : null;
        const base = loc ? loc.language : String(raw).split("-")[0].toLowerCase();
        document.documentElement.lang = sp ? raw : (base || "en");
        document.documentElement.dir = ["ar", "he", "fa", "ur"].includes(base) ? "rtl" : "ltr";
      }} catch (_) {{}}
    }}

    syncDashboardDocumentLocale();
    render(currentState);
    loadAccounts({{ quiet: true }});
    loadSpaces({{ quiet: true }});
    pollSyncStatus();
  </script>
  {app_install_widget}
</body>
</html>
"""


class HostingManager:
    """Manages local/intranet hosting configuration, Sanctuary HTTP dashboard, and Server Manager sync."""

    def __init__(
        self,
        *,
        state_dir: Path | str | None = None,
        vault_dir: Path | str | None = None,
        status_provider: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self._explicit_state_dir = Path(state_dir).expanduser() if state_dir is not None else None
        self._explicit_vault_dir = Path(vault_dir).expanduser() if vault_dir is not None else None
        self._status_provider = status_provider or (
            lambda: _default_service_metadata(state_dir=self.state_dir, vault_dir=self._explicit_vault_dir)
        )
        self._lock = threading.RLock()
        self._connect_jobs_lock = threading.Lock()
        self._connect_jobs: dict[str, dict[str, Any]] = {}
        self._latest_connect_job_id: str | None = None
        self._sync_jobs_lock = threading.Lock()
        self._sync_jobs: dict[str, dict[str, Any]] = {}
        self._latest_sync_job_id: str | None = None
        self._server: _SanctuaryHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._bound_host: str | None = None
        self._bound_port: int | None = None
        self._last_sm_result: dict[str, Any] | None = None
        self._cdp_bridge = PersistentCDPBridge(state_dir=self.state_dir)

    @property
    def state_dir(self) -> Path:
        return resolve_state_dir(self._explicit_state_dir)

    @property
    def config_path(self) -> Path:
        return self.state_dir / "hosting.json"

    @property
    def pid_path(self) -> Path:
        return self.state_dir / "hosting.pid"

    def load_config(self) -> HostingConfig:
        with self._lock:
            path = self.config_path
            if path.is_file():
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        return HostingConfig.from_dict(raw)
                except (OSError, json.JSONDecodeError):
                    pass
            return HostingConfig()

    def save_config(self, cfg: HostingConfig) -> HostingConfig:
        with self._lock:
            cfg.updated_at = _now_iso()
            _atomic_write_json(self.config_path, cfg.to_storage_dict())
            return cfg

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._server is not None and self._thread is not None and self._thread.is_alive()

    @property
    def bound_port(self) -> int | None:
        with self._lock:
            return self._bound_port

    def _sync_server_manager(self, cfg: HostingConfig, *, async_call: bool = True) -> dict[str, Any]:
        port = self._bound_port if self.is_running and self._bound_port else cfg.port
        kwargs = {
            "server_id": SERVICE_ID,
            "name": SERVICE_NAME,
            "blurb": SERVICE_BLURB,
            "local_hostname": LOCAL_HOSTNAME,
            "port": port,
            "bind_host": cfg.bind_host,
            "expected_exposure": cfg.mode,
            "category": "mcp",
            "avatar_preset": "mcp-bridge",
            "health_url": HEALTH_URL,
        }
        try:
            if async_call:
                register_async(**kwargs)
                return {"scheduled": True, "expected_exposure": cfg.mode, "local_hostname": LOCAL_HOSTNAME}
            res = register_with_server_manager(**kwargs)
            self._last_sm_result = res
            return res
        except Exception:
            return {"registered": False, "opted_out_ok": True}

    def status(self, *, is_loopback_client: bool = True) -> dict[str, Any]:
        """Return safe hosting status metadata (NEVER includes raw bearer_token)."""
        cfg = self.load_config()
        running = self.is_running
        active_port = self._bound_port if (running and self._bound_port is not None) else cfg.port
        active_host = self._bound_host if (running and self._bound_host) else cfg.bind_host
        lan_ips = detect_lan_ipv4_addresses()
        lan_urls = [f"http://{ip}:{active_port}/" for ip in lan_ips] if cfg.mode == "intranet" else []
        lan_mcp_urls = [f"http://{ip}:{cfg.mcp_http_port}/mcp" for ip in lan_ips] if cfg.mode == "intranet" else []
        try:
            svc_meta = dict(self._status_provider() or {})
        except Exception:
            svc_meta = {}

        return {
            "service": SERVICE_ID,
            "name": SERVICE_NAME,
            "version": __version__,
            "mode": cfg.mode,
            "expected_exposure": cfg.mode,
            "running": running,
            "bind_host": active_host,
            "port": active_port,
            "mcp_http_port": cfg.mcp_http_port,
            "mcp_http_path": "/mcp",
            "local_hostname": LOCAL_HOSTNAME,
            "canonical_url": CANONICAL_URL,
            "dashboard_url": CANONICAL_URL,
            "health_url": HEALTH_URL,
            "lan_ips": lan_ips,
            "lan_urls": lan_urls,
            "lan_mcp_http_urls": lan_mcp_urls,
            "require_auth": cfg.require_auth,
            "token_configured": bool(cfg.bearer_token),
            "token_preview": mask_token(cfg.bearer_token),
            "config_path": str(self.config_path),
            "updated_at": cfg.updated_at or None,
            "is_loopback_client": bool(is_loopback_client),
            "service_status": svc_meta,
            "server_manager_url": f"{SERVER_MANAGER_URL.rstrip('/')}/",
            "server_manager": self._last_sm_result or {"local_hostname": LOCAL_HOSTNAME},
        }

    def enable_intranet(
        self,
        *,
        require_auth: bool = True,
        port: int | None = None,
        rebind: bool = True,
        sync_server_manager: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg.mode = "intranet"
            cfg.require_auth = bool(require_auth)
            if port is not None:
                cfg.port = int(port)
            if not cfg.bearer_token:
                cfg.bearer_token = generate_bearer_token()
            self.save_config(cfg)
            was_running = self.is_running
            cur_port = self._bound_port

        if was_running and rebind:
            self.stop()
            self.start(port=port if port is not None else cur_port, sync_server_manager=sync_server_manager)
        elif sync_server_manager:
            self._sync_server_manager(cfg, async_call=True)

        return self.status()

    def disable_intranet(
        self,
        *,
        rebind: bool = True,
        sync_server_manager: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg.mode = "local_only"
            self.save_config(cfg)
            was_running = self.is_running
            cur_port = self._bound_port

        if was_running and rebind:
            self.stop()
            self.start(port=cur_port, sync_server_manager=sync_server_manager)
        elif sync_server_manager:
            self._sync_server_manager(cfg, async_call=True)

        return self.status()

    def rotate_token(self, *, sync_server_manager: bool = False) -> dict[str, Any]:
        with self._lock:
            cfg = self.load_config()
            cfg.bearer_token = generate_bearer_token()
            self.save_config(cfg)
        if sync_server_manager:
            self._sync_server_manager(cfg, async_call=True)
        return self.status()

    def _reveal_token_loopback(self) -> dict[str, Any]:
        cfg = self.load_config()
        if not cfg.bearer_token:
            cfg.bearer_token = generate_bearer_token()
            self.save_config(cfg)
        return {
            "status": "ok",
            "bearer_token": cfg.bearer_token,
            "token_preview": mask_token(cfg.bearer_token),
        }

    # ------------------------------------------------------------------
    # Multi-Account Manager & Background Connect / Refresh Job Tracker
    # ------------------------------------------------------------------

    def get_account_store(self) -> AccountStore:
        return AccountStore(state_dir=self.state_dir)

    @staticmethod
    def _copy_safe_job(job: dict[str, Any] | None) -> dict[str, Any] | None:
        if not job:
            return None
        copied = dict(job)
        if isinstance(copied.get("account"), dict):
            copied["account"] = dict(copied["account"])
        return copied

    def get_active_connect_job(self) -> dict[str, Any] | None:
        """Return currently running connect/refresh job, or most recent job (safe metadata only)."""
        with self._connect_jobs_lock:
            for job in reversed(list(self._connect_jobs.values())):
                if job.get("status") == "running":
                    return self._copy_safe_job(job)
            if self._latest_connect_job_id and self._latest_connect_job_id in self._connect_jobs:
                return self._copy_safe_job(self._connect_jobs[self._latest_connect_job_id])
            return None

    def list_accounts_safe(self, *, is_loopback_client: bool = True) -> dict[str, Any]:
        """Return safe connected accounts list, webhook count, and active background job (zero secrets)."""
        store = self.get_account_store()
        accounts = [a.safe_dict() for a in store.list_accounts()]
        webhooks = store.list_webhooks()
        return {
            "accounts": accounts,
            "default_account": store.get_default_alias(),
            "webhooks_count": len(webhooks),
            "active_job": self.get_active_connect_job(),
            "is_loopback_client": bool(is_loopback_client),
            "canonical_url": CANONICAL_URL,
        }

    def start_connect_account_job(
        self,
        *,
        alias: str = "",
        mode: str = "web",
        label: str = "",
        authuser: int = 0,
        make_default: bool = False,
        timeout_seconds: int = 180,
        browser: str | None = None,
    ) -> dict[str, Any]:
        """Launch a background daemon thread to connect a Google Chat account (zero-GCP web or OAuth)."""
        clean_mode = (mode or "web").strip().lower()
        if clean_mode not in ("web", "oauth"):
            raise ValueError("Unsupported mode. Use 'web' (zero-GCP Chromium profile) or 'oauth'.")
        try:
            authuser_int = int(authuser)
        except (TypeError, ValueError) as exc:
            raise ValueError("`authuser` must be a non-negative integer.") from exc
        if authuser_int < 0:
            raise ValueError("`authuser` must be >= 0.")

        clean_browser = (browser or "").strip()
        chosen_browser = resolve_browser_choice(
            clean_browser or None,
            state_dir=self.state_dir,
            require_chromium=(clean_mode == "web"),
        )
        if clean_browser and clean_browser.lower() != "auto":
            try:
                set_preferred_browser(clean_browser, state_dir=self.state_dir)
            except ValueError:
                pass
        browser_name = str(chosen_browser.get("name") or chosen_browser.get("id") or "Browser")
        browser_id = str(chosen_browser.get("id") or "")

        raw_alias = (alias or "").strip()
        job_alias = slugify_account(raw_alias) if raw_alias else f"{clean_mode}_{authuser_int}"
        clean_label = (label or "").strip()
        timeout_int = max(15, min(600, int(timeout_seconds or 180)))

        live_ready = bool(chosen_browser.get("live_attach_ready"))
        job_id = f"job_{secrets.token_hex(6)}"
        job: dict[str, Any] = {
            "job_id": job_id,
            "kind": "connect",
            "alias": job_alias,
            "mode": clean_mode,
            "browser": browser_id,
            "browser_name": browser_name,
            "live_attach": live_ready and clean_mode == "web",
            "label": clean_label,
            "authuser": authuser_int,
            "status": "running",
            "message": (
                f"Attaching to your live {browser_name} window for '{job_alias}' — click Allow in {browser_name} if prompted…"
                if (clean_mode == "web" and live_ready)
                else (
                    f"Opening {browser_name} for '{job_alias}' Google Chat sign-in…"
                    if clean_mode == "web"
                    else f"Opening Google OAuth sign-in in your live {browser_name} for '{job_alias}'…"
                )
            ),
            "started_at": _now_iso(),
            "finished_at": None,
            "account": None,
            "error": None,
        }

        with self._connect_jobs_lock:
            for existing in self._connect_jobs.values():
                if existing.get("status") == "running" and existing.get("alias") == job_alias:
                    raise RuntimeError(f"A connect or refresh job is already running for account {job_alias!r}.")
            self._connect_jobs[job_id] = job
            self._latest_connect_job_id = job_id

        state_dir = self.state_dir

        def _worker() -> None:
            store = AccountStore(state_dir=state_dir)
            try:
                if clean_mode == "web":
                    web_kwargs: dict[str, Any] = {
                        "alias": raw_alias or None,
                        "authuser": authuser_int,
                        "headless": False,
                        "timeout_seconds": timeout_int,
                        "make_default": bool(make_default),
                    }
                    if clean_browser:
                        web_kwargs["browser"] = browser_id or clean_browser
                    res = browser_login_web_session(store, **web_kwargs)
                else:
                    oauth_kwargs: dict[str, Any] = {
                        "alias": raw_alias or None,
                        "timeout_seconds": timeout_int,
                        "make_default": bool(make_default),
                    }
                    if clean_browser:
                        oauth_kwargs["browser"] = browser_id or clean_browser
                    res = oauth_login_loopback(store, **oauth_kwargs)
                acct_safe = dict(res.get("account") or {})
                connected_alias = str(acct_safe.get("alias") or job_alias)
                if clean_label:
                    labeled = store.add_label(connected_alias, clean_label)
                    acct_safe = labeled.safe_dict()
                email_part = f" ({acct_safe['email']})" if acct_safe.get("email") else ""
                with self._connect_jobs_lock:
                    cur = self._connect_jobs[job_id]
                    cur["status"] = "completed"
                    cur["alias"] = connected_alias
                    cur["account"] = acct_safe
                    cur["message"] = f"Connected {connected_alias}{email_part} via {browser_name}"
                    cur["finished_at"] = _now_iso()
            except Exception as exc:
                err_msg = _sanitize_job_error(exc)
                with self._connect_jobs_lock:
                    cur = self._connect_jobs[job_id]
                    cur["status"] = "failed"
                    cur["error"] = err_msg
                    cur["message"] = f"Connect failed: {err_msg}"
                    cur["finished_at"] = _now_iso()

        threading.Thread(
            target=_worker,
            daemon=True,
            name=f"roshi-gchat-connect-{job_alias}",
        ).start()

        return {
            "status": "started",
            "job_id": job_id,
            "alias": job_alias,
            "mode": clean_mode,
            "browser": browser_id,
            "browser_name": browser_name,
            "job": self._copy_safe_job(job),
        }

    def start_refresh_account_job(
        self,
        *,
        account: str | None = None,
        timeout_seconds: int = 45,
    ) -> dict[str, Any]:
        """Launch a background daemon thread for silent headless web refresh or OAuth token verification."""
        store = self.get_account_store()
        profile = store.get_account(account)
        timeout_int = max(12, min(180, int(timeout_seconds or 45)))

        job_id = f"job_{secrets.token_hex(6)}"
        job: dict[str, Any] = {
            "job_id": job_id,
            "kind": "refresh",
            "alias": profile.alias,
            "mode": profile.mode,
            "status": "running",
            "message": (
                f"Silently refreshing '{profile.alias}' web session in headless Chrome/Edge…"
                if profile.mode == "web"
                else f"Verifying '{profile.alias}' ({profile.mode}) credentials…"
            ),
            "started_at": _now_iso(),
            "finished_at": None,
            "account": None,
            "error": None,
        }

        with self._connect_jobs_lock:
            for existing in self._connect_jobs.values():
                if existing.get("status") == "running" and existing.get("alias") == profile.alias:
                    raise RuntimeError(f"A connect or refresh job is already running for account {profile.alias!r}.")
            self._connect_jobs[job_id] = job
            self._latest_connect_job_id = job_id

        state_dir = self.state_dir
        target_alias = profile.alias
        target_mode = profile.mode

        def _worker() -> None:
            worker_store = AccountStore(state_dir=state_dir)
            try:
                if target_mode == "web":
                    res = refresh_web_session(worker_store, target_alias, timeout_seconds=timeout_int)
                    acct_safe = dict(res.get("account") or worker_store.get_account(target_alias).safe_dict())
                    done_msg = f"Silently refreshed '{target_alias}' web session"
                else:
                    prof = worker_store.get_account(target_alias)
                    _ = get_valid_bearer_token(worker_store, prof)  # Never expose raw token!
                    if prof.mode != "env":
                        prof.last_verified_at = _now_iso()
                        prof = worker_store.upsert_account(prof, make_default=prof.is_default)
                    acct_safe = prof.safe_dict()
                    done_msg = f"Verified '{target_alias}' ({prof.mode}) token"

                with self._connect_jobs_lock:
                    cur = self._connect_jobs[job_id]
                    cur["status"] = "completed"
                    cur["account"] = acct_safe
                    cur["message"] = done_msg
                    cur["finished_at"] = _now_iso()
            except Exception as exc:
                err_msg = _sanitize_job_error(exc)
                with self._connect_jobs_lock:
                    cur = self._connect_jobs[job_id]
                    cur["status"] = "failed"
                    cur["error"] = err_msg
                    cur["message"] = f"Refresh failed: {err_msg}"
                    cur["finished_at"] = _now_iso()

        threading.Thread(
            target=_worker,
            daemon=True,
            name=f"roshi-gchat-refresh-{target_alias}",
        ).start()

        return {
            "status": "started",
            "job_id": job_id,
            "alias": target_alias,
            "mode": target_mode,
            "job": self._copy_safe_job(job),
        }

    def perform_account_action(
        self,
        *,
        action: str,
        account: str,
        label: str = "",
    ) -> dict[str, Any]:
        """Execute set_default, add_label, remove_label, or remove via AccountStore (never deletes vault)."""
        act = (action or "").strip().lower()
        acct = (account or "").strip()
        if not acct:
            raise ValueError("`account` is required.")
        store = self.get_account_store()

        if act == "set_default":
            prof = store.set_default_account(acct)
            return {
                "status": "ok",
                "action": "set_default",
                "default_account": prof.alias,
                "account": prof.safe_dict(),
                "accounts": [a.safe_dict() for a in store.list_accounts()],
            }
        if act == "add_label":
            prof = store.add_label(acct, label)
            return {
                "status": "ok",
                "action": "add_label",
                "account": prof.safe_dict(),
                "accounts": [a.safe_dict() for a in store.list_accounts()],
            }
        if act == "remove_label":
            prof = store.remove_label(acct, label)
            return {
                "status": "ok",
                "action": "remove_label",
                "account": prof.safe_dict(),
                "accounts": [a.safe_dict() for a in store.list_accounts()],
            }
        if act == "remove":
            res = store.remove_account(acct)
            return {
                "status": "ok",
                "action": "remove",
                "removed": res["removed"],
                "remaining_accounts": res["remaining_accounts"],
                "default_account": store.get_default_alias(),
                "accounts": [a.safe_dict() for a in store.list_accounts()],
            }
        raise ValueError(
            "Unsupported action. Use 'set_default', 'add_label', 'remove_label', or 'remove'."
        )

    # ------------------------------------------------------------------
    # Vaulted Spaces, Messages, FTS5 Search, Background Sync & Sending
    # ------------------------------------------------------------------

    def get_chat_components(self) -> tuple[AccountStore, Any, Any, Any]:
        """Return `(store, policy, vault, client)` scoped to this manager's state/vault dirs."""
        from .client import GoogleChatClient
        from .policy import PrivacyPolicy
        from .vault import ChatVault

        sdir = self.state_dir
        pol = PrivacyPolicy(path=sdir / "privacy_policy.json")
        store = AccountStore(state_dir=sdir)
        vlt = ChatVault(vault_dir=self._explicit_vault_dir, policy=pol)
        cli_obj = GoogleChatClient(
            store=store,
            policy=pol,
            vault=vlt,
            cdp_bridge=self._cdp_bridge,
            allow_daemon_proxy=False,
        )
        return store, pol, vlt, cli_obj

    def execute_bridge_op(self, payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """Execute a live-browser Google Chat operation on the daemon's persistent bridge session."""
        from .client import WebSessionExpiredError

        op = str(payload.get("op") or "").strip().lower()
        store, _, _, cli_obj = self.get_chat_components()
        try:
            if op == "list_spaces":
                res = cli_obj.list_spaces(
                    account=payload.get("account"),
                    search=payload.get("search"),
                    space_type=payload.get("space_type"),
                    page_size=int(payload.get("limit") or 100),
                )
            elif op == "list_spaces_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_list_spaces_once(prof)
            elif op == "sync_account_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_sync_account_once(
                    prof,
                    max_spaces=int(payload.get("max_spaces") or 30),
                    max_messages_per_space=int(payload.get("max_messages_per_space") or 100),
                    download_media=bool(payload.get("download_media", False)),
                )
            elif op == "fast_probe_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_fast_probe_account_once(
                    prof,
                    hot_spaces=list(payload.get("hot_spaces") or ()),
                    force_all=bool(payload.get("force_all", False)),
                    max_spaces=int(payload.get("max_spaces") or 30),
                    max_messages_per_space=int(payload.get("max_messages_per_space") or 30),
                    sync_changed_only=bool(payload.get("sync_changed_only", True)),
                    download_media=bool(payload.get("download_media", False)),
                )
            elif op == "fetch_messages_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_fetch_messages_once(
                    prof,
                    str(payload.get("space_id") or ""),
                    str(payload.get("space_name") or ""),
                    limit=int(payload.get("limit") or 50),
                )
            elif op == "send_message_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_send_message_once(
                    prof,
                    str(payload.get("space_id") or ""),
                    str(payload.get("text") or ""),
                )
            elif op == "send_voice_message_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_send_voice_message_once(
                    prof,
                    str(payload.get("space_id") or ""),
                    Path(str(payload.get("audio_path") or "")),
                    text=str(payload.get("text") or ""),
                    synthesized_meta=payload.get("synthesized_meta"),
                )
            elif op == "download_web_attachment_raw":
                import base64

                prof = store.get_account(payload.get("account"))
                att_payload = dict(payload.get("attachment") or {})
                blob, ctype, ext = cli_obj._download_web_attachment_with_profile(
                    prof, att_payload
                )
                res = {
                    "b64": base64.b64encode(blob).decode("ascii"),
                    "content_type": ctype,
                    "extension": ext,
                    "size_bytes": len(blob),
                }
            elif op == "download_voice_message_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_download_voice_message_once(
                    prof,
                    str(payload.get("space_id") or ""),
                    play_index=int(payload.get("play_index", -1)),
                    output_path=payload.get("output_path"),
                    message_id=payload.get("message_id"),
                )
            elif op == "list_reactions_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_list_reactions_once(
                    prof,
                    str(payload.get("space_id") or ""),
                    message_id=str(payload.get("message_id") or ""),
                    text_match=str(payload.get("text_match") or ""),
                    sender_match=str(payload.get("sender_match") or ""),
                )
            elif op == "add_reaction_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_add_reaction_once(
                    prof,
                    str(payload.get("space_id") or ""),
                    emoji=str(payload.get("emoji") or ""),
                    message_id=str(payload.get("message_id") or ""),
                    text_match=str(payload.get("text_match") or ""),
                    sender_match=str(payload.get("sender_match") or ""),
                )
            elif op == "delete_reaction_raw":
                prof = store.get_account(payload.get("account"))
                res = cli_obj._web_delete_reaction_once(
                    prof,
                    str(payload.get("space_id") or ""),
                    emoji=str(payload.get("emoji") or ""),
                    message_id=str(payload.get("message_id") or ""),
                    text_match=str(payload.get("text_match") or ""),
                    sender_match=str(payload.get("sender_match") or ""),
                )
            elif op == "send_voice_message":
                res = cli_obj.send_voice_message(
                    str(payload.get("space") or ""),
                    audio_path=payload.get("audio_path"),
                    text=payload.get("text"),
                    voice_profile=payload.get("voice_profile"),
                    account=payload.get("account"),
                    dry_run=bool(payload.get("dry_run", True)),
                )
            elif op == "sync_space":
                res = cli_obj.sync_space(
                    str(payload.get("space") or ""),
                    account=payload.get("account"),
                    max_messages=int(payload.get("max_messages") or 250),
                    download_media=bool(payload.get("download_media", True)),
                )
            elif op == "sync_all":
                res = cli_obj.sync_all_spaces(
                    account=payload.get("account"),
                    all_accounts=bool(payload.get("all_accounts", False)),
                    max_messages_per_space=int(payload.get("max_messages_per_space") or 250),
                    download_media=bool(payload.get("download_media", True)),
                )
            elif op == "send_message":
                res = cli_obj.send_message(
                    str(payload.get("space") or ""),
                    str(payload.get("text") or ""),
                    account=payload.get("account"),
                    thread_name=payload.get("thread_name"),
                    thread_key=payload.get("thread_key"),
                    attachments=list(payload.get("attachments") or []) or None,
                    dry_run=bool(payload.get("dry_run", True)),
                )
            else:
                return int(HTTPStatus.BAD_REQUEST), {"error": f"Unsupported bridge op {op!r}.", "error_type": "ValueError"}
            return int(HTTPStatus.OK), {"status": "ok", "op": op, "result": res, "bridge": self._cdp_bridge.status()}
        except WebSessionExpiredError as exc:
            return int(HTTPStatus.FORBIDDEN), {"error": str(exc), "error_type": "WebSessionExpiredError"}
        except PermissionError as exc:
            return int(HTTPStatus.FORBIDDEN), {"error": str(exc), "error_type": "PermissionError"}
        except LookupError as exc:
            return int(HTTPStatus.NOT_FOUND), {"error": str(exc), "error_type": "LookupError"}
        except ValueError as exc:
            return int(HTTPStatus.BAD_REQUEST), {"error": str(exc), "error_type": "ValueError"}
        except TimeoutError as exc:
            return int(HTTPStatus.REQUEST_TIMEOUT), {"error": str(exc), "error_type": "TimeoutError"}
        except Exception as exc:
            return int(HTTPStatus.INTERNAL_SERVER_ERROR), {"error": _sanitize_job_error(exc), "error_type": type(exc).__name__}

    def get_active_sync_job(self) -> dict[str, Any] | None:
        with self._sync_jobs_lock:
            for job in reversed(list(self._sync_jobs.values())):
                if job.get("status") == "running":
                    return dict(job)
            if self._latest_sync_job_id and self._latest_sync_job_id in self._sync_jobs:
                return dict(self._sync_jobs[self._latest_sync_job_id])
            return None

    def list_spaces_safe(
        self,
        *,
        account: str | None = None,
        search: str | None = None,
        space_type: str | None = None,
        limit: int = 150,
        is_loopback_client: bool = True,
    ) -> dict[str, Any]:
        _, _, vlt, _ = self.get_chat_components()
        spaces = vlt.list_spaces(
            account=(account or "").strip() or None,
            search=(search or "").strip() or None,
            space_type=(space_type or "").strip() or None,
            limit=max(1, min(500, int(limit or 150))),
        )
        return {
            "count": len(spaces),
            "spaces": spaces,
            "vault_stats": vlt.stats(),
            "sync_job": self.get_active_sync_job(),
            "is_loopback_client": bool(is_loopback_client),
        }

    def get_messages_safe(
        self,
        *,
        space: str,
        account: str | None = None,
        thread_id: str | None = None,
        sender: str | None = None,
        search: str | None = None,
        limit: int = 100,
        ascending: bool = True,
    ) -> dict[str, Any]:
        clean_space = (space or "").strip()
        if not clean_space:
            raise ValueError("`space` query parameter is required.")
        _, _, vlt, _ = self.get_chat_components()
        return vlt.get_messages(
            clean_space,
            account=(account or "").strip() or None,
            thread_id=(thread_id or "").strip() or None,
            sender=(sender or "").strip() or None,
            search=(search or "").strip() or None,
            ascending=bool(ascending),
            limit=max(1, min(500, int(limit or 100))),
        )

    def search_messages_safe(
        self,
        *,
        query: str = "",
        account: str | None = None,
        space: str | None = None,
        sender: str | None = None,
        since: str | None = None,
        until: str | None = None,
        regex: bool = False,
        has_media: bool = False,
        context_messages: int = 0,
        limit: int = 60,
    ) -> dict[str, Any]:
        _, _, vlt, _ = self.get_chat_components()
        results = vlt.search_messages(
            query=query,
            account=(account or "").strip() or None,
            space=(space or "").strip() or None,
            sender=(sender or "").strip() or None,
            since=(since or "").strip() or None,
            until=(until or "").strip() or None,
            regex=bool(regex),
            has_media=bool(has_media),
            context_messages=max(0, min(5, int(context_messages or 0))),
            limit=max(1, min(200, int(limit or 60))),
        )
        return {
            "query": query,
            "count": len(results),
            "results": results,
        }

    def send_message_safe(
        self,
        *,
        space: str,
        text: str,
        account: str | None = None,
        thread_name: str | None = None,
        thread_key: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        clean_space = (space or "").strip()
        clean_text = (text or "").strip()
        if not clean_space:
            raise ValueError("`space` is required.")
        if not clean_text:
            raise ValueError("`text` cannot be empty.")
        _, _, _, cli_obj = self.get_chat_components()
        return cli_obj.send_message(
            clean_space,
            clean_text,
            account=(account or "").strip() or None,
            thread_name=(thread_name or "").strip() or None,
            thread_key=(thread_key or "").strip() or None,
            dry_run=bool(dry_run),
        )

    def start_sync_job(
        self,
        *,
        account: str | None = None,
        space: str | None = None,
        all_accounts: bool = False,
        max_messages: int = 100,
    ) -> dict[str, Any]:
        """Launch a background daemon thread to sync Google Chat spaces & messages into the local vault."""
        clean_acct = (account or "").strip() or None
        clean_space = (space or "").strip() or None
        use_all = bool(all_accounts or (not clean_acct and not clean_space))
        max_msgs = max(10, min(500, int(max_messages or 100)))

        store = self.get_account_store()
        if not store.list_accounts():
            raise LookupError("No Google Chat accounts are connected yet. Connect an account first.")

        with self._sync_jobs_lock:
            for existing in self._sync_jobs.values():
                if existing.get("status") == "running":
                    raise RuntimeError("A Google Chat sync is already running. Wait for it to finish.")
            job_id = f"sync_{secrets.token_hex(6)}"
            scope_label = (
                f"space {clean_space}"
                if clean_space
                else (f"account '{clean_acct}'" if clean_acct else "all connected accounts")
            )
            job: dict[str, Any] = {
                "job_id": job_id,
                "status": "running",
                "account": clean_acct,
                "space": clean_space,
                "all_accounts": use_all,
                "message": f"Syncing {scope_label}…",
                "started_at": _now_iso(),
                "finished_at": None,
                "synced_spaces": 0,
                "added_messages": 0,
                "errors": [],
                "reauth_accounts": [],
                "vault_stats": None,
                "error": None,
            }
            self._sync_jobs[job_id] = job
            self._latest_sync_job_id = job_id

        def _update_progress(msg: str) -> None:
            with self._sync_jobs_lock:
                cur = self._sync_jobs.get(job_id)
                if cur and cur.get("status") == "running":
                    cur["message"] = msg

        def _worker() -> None:
            _, _, vlt, cli_obj = self.get_chat_components()
            try:
                if clean_space:
                    res = cli_obj.sync_space(
                        clean_space,
                        account=clean_acct,
                        max_messages=max_msgs,
                        download_media=True,
                    )
                    synced_spaces = 1
                    added_msgs = int(res.get("added", 0))
                    errs: list[dict[str, Any]] = []
                    reauth_accts: list[str] = []
                    vstats = vlt.stats()
                else:
                    res = cli_obj.sync_all_spaces(
                        account=clean_acct,
                        all_accounts=use_all,
                        max_messages_per_space=max_msgs,
                        download_media=True,
                        progress_cb=_update_progress,
                    )
                    results_list = list(res.get("results") or [])
                    errs = [r for r in results_list if isinstance(r, dict) and r.get("error")]
                    synced_spaces = len([r for r in results_list if isinstance(r, dict) and not r.get("error")])
                    added_msgs = sum(int(r.get("added", 0) or 0) for r in results_list if isinstance(r, dict))
                    reauth_accts = sorted(
                        {
                            str(r.get("account") or "")
                            for r in errs
                            if r.get("account")
                            and ("expired" in str(r.get("error", "")).lower() or "reauth" in str(r.get("error", "")).lower())
                        }
                    )
                    vstats = res.get("vault_stats") or vlt.stats()

                summary = f"Synced {synced_spaces} space(s) · {added_msgs} new message(s)"
                if reauth_accts:
                    summary += f" · {len(reauth_accts)} account(s) need quick live Chrome reconnect ({', '.join(reauth_accts)})"
                elif errs:
                    summary += f" · {len(errs)} error(s)"
                with self._sync_jobs_lock:
                    cur = self._sync_jobs[job_id]
                    cur["status"] = "completed"
                    cur["synced_spaces"] = synced_spaces
                    cur["added_messages"] = added_msgs
                    cur["errors"] = errs[:20]
                    cur["reauth_accounts"] = reauth_accts
                    cur["vault_stats"] = vstats
                    cur["message"] = summary
                    cur["finished_at"] = _now_iso()
            except Exception as exc:
                err_msg = _sanitize_job_error(exc)
                with self._sync_jobs_lock:
                    cur = self._sync_jobs[job_id]
                    cur["status"] = "failed"
                    cur["error"] = err_msg
                    cur["message"] = f"Sync failed: {err_msg}"
                    cur["finished_at"] = _now_iso()

        threading.Thread(
            target=_worker,
            daemon=True,
            name=f"roshi-gchat-sync-{job_id}",
        ).start()

        return {
            "status": "started",
            "job_id": job_id,
            "job": self.get_active_sync_job(),
        }

    def _schedule_rebind(self, target_port: int) -> None:
        def _worker() -> None:
            time.sleep(0.04)
            try:
                self.stop()
                self.start(port=target_port, sync_server_manager=True)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True, name=f"roshi-rebind-{SERVICE_ID}").start()

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        manager = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def send_response(self, code: int, message: str | None = None) -> None:
                self._rsh_nosniff_sent = False
                super().send_response(code, message)

            def send_header(self, keyword: str, value: str) -> None:
                if str(keyword or "").strip().lower() == "x-content-type-options":
                    self._rsh_nosniff_sent = True
                super().send_header(keyword, value)

            def end_headers(self) -> None:
                if not getattr(self, "_rsh_capturing_html", False):
                    if not getattr(self, "_rsh_nosniff_sent", False):
                        self._rsh_nosniff_sent = True
                        self.send_header("X-Content-Type-Options", "nosniff")
                    if (
                        not getattr(self, "_rsh_cors_injected", False)
                        and getattr(self, "_rsh_cors_origin", None)
                    ):
                        self._rsh_cors_injected = True
                        self.send_header("Access-Control-Allow-Origin", str(self._rsh_cors_origin))
                        self.send_header("Vary", "Origin")
                        self.send_header("Access-Control-Allow-Credentials", "true")
                super().end_headers()

            def _enforce_http_security(self, method: str, path: str) -> bool:
                from .lan_share import enforce_handler_http_security

                cfg = manager.load_config()
                return enforce_handler_http_security(
                    self,
                    method,
                    path,
                    local_hostname=LOCAL_HOSTNAME,
                    intranet_enabled=(
                        str(cfg.mode or "local_only") == "intranet"
                        or cfg.bind_host in ("0.0.0.0", "::")
                    ),
                )

            def do_OPTIONS(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                self._enforce_http_security("OPTIONS", path)

            def _send_bytes(
                self,
                status: int,
                body: bytes,
                content_type: str,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(
                self,
                payload: dict[str, Any],
                status: int = HTTPStatus.OK,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                body = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers)

            def _client_is_loopback(self) -> bool:
                client_ip = self.client_address[0] if self.client_address else ""
                return is_request_loopback(client_ip, self.headers)

            def _enforce_access(self, *, require_auth_if_intranet: bool) -> bool:
                cfg = manager.load_config()
                loopback = self._client_is_loopback()
                if loopback:
                    return True
                if cfg.mode != "intranet":
                    self._send_json(
                        {"error": "Service is in local_only mode; intranet/LAN access is disabled."},
                        status=HTTPStatus.FORBIDDEN,
                    )
                    return False
                if require_auth_if_intranet and cfg.require_auth:
                    provided = _extract_bearer_token(self.headers)
                    expected = cfg.bearer_token
                    if not expected or not provided or not hmac.compare_digest(provided, expected):
                        self._send_json(
                            {"error": "Unauthorized: valid Authorization: Bearer <token> header required."},
                            status=HTTPStatus.UNAUTHORIZED,
                            extra_headers={"WWW-Authenticate": f'Bearer realm="{SERVICE_ID}"'},
                        )
                        return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                if not self._enforce_http_security("GET", path):
                    return

                if path == "/api/v1/health":
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    cfg = manager.load_config()
                    self._send_json(
                        {
                            "status": "ok",
                            "service": SERVICE_ID,
                            "name": SERVICE_NAME,
                            "version": __version__,
                            "mode": cfg.mode,
                            "dashboard_url": CANONICAL_URL,
                        }
                    )
                    return

                if path == "/api/v1/hosting":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    self._send_json(manager.status(is_loopback_client=self._client_is_loopback()))
                    return

                if path == "/api/v1/accounts":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    self._send_json(manager.list_accounts_safe(is_loopback_client=self._client_is_loopback()))
                    return

                if path == "/api/v1/sync/status":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    _, _, vlt, _ = manager.get_chat_components()
                    self._send_json(
                        {
                            "sync_job": manager.get_active_sync_job(),
                            "vault_stats": vlt.stats(),
                            "is_loopback_client": self._client_is_loopback(),
                        }
                    )
                    return

                if path == "/api/v1/spaces":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    try:
                        limit_val = int(qs.get("limit", ["150"])[0] or "150")
                    except ValueError:
                        limit_val = 150
                    self._send_json(
                        manager.list_spaces_safe(
                            account=qs.get("account", [""])[0] or None,
                            search=qs.get("search", [""])[0] or None,
                            space_type=qs.get("space_type", [""])[0] or None,
                            limit=limit_val,
                            is_loopback_client=self._client_is_loopback(),
                        )
                    )
                    return

                if path == "/api/v1/messages":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    try:
                        limit_val = int(qs.get("limit", ["100"])[0] or "100")
                    except ValueError:
                        limit_val = 100
                    asc_raw = (qs.get("ascending", ["1"])[0] or "1").strip().lower()
                    asc_val = asc_raw not in ("0", "false", "no")
                    try:
                        res = manager.get_messages_safe(
                            space=qs.get("space", [""])[0],
                            account=qs.get("account", [""])[0] or None,
                            thread_id=qs.get("thread_id", [""])[0] or None,
                            sender=qs.get("sender", [""])[0] or None,
                            search=qs.get("search", [""])[0] or None,
                            limit=limit_val,
                            ascending=asc_val,
                        )
                        self._send_json(res)
                    except LookupError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                    except PermissionError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.FORBIDDEN)
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return

                if path == "/api/v1/search":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    try:
                        limit_val = int(qs.get("limit", ["60"])[0] or "60")
                    except ValueError:
                        limit_val = 60
                    try:
                        ctx_val = int(qs.get("context", ["0"])[0] or "0")
                    except ValueError:
                        ctx_val = 0
                    regex_val = (qs.get("regex", ["0"])[0] or "0").strip().lower() in ("1", "true", "yes")
                    media_val = (qs.get("has_media", ["0"])[0] or "0").strip().lower() in ("1", "true", "yes")
                    try:
                        res = manager.search_messages_safe(
                            query=qs.get("q", qs.get("query", [""]))[0],
                            account=qs.get("account", [""])[0] or None,
                            space=qs.get("space", [""])[0] or None,
                            sender=qs.get("sender", [""])[0] or None,
                            since=qs.get("since", [""])[0] or None,
                            until=qs.get("until", [""])[0] or None,
                            regex=regex_val,
                            has_media=media_val,
                            context_messages=ctx_val,
                            limit=limit_val,
                        )
                        self._send_json(res)
                    except PermissionError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.FORBIDDEN)
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return

                if path == "/api/v1/bridge/status":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    self._send_json({"status": "ok", "bridge": manager._cdp_bridge.status()})
                    return

                if path == "/api/v1/auth/browsers":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    self._send_json(
                        {
                            "browsers": detect_installed_browsers(),
                            "preferred_browser": get_preferred_browser(manager.state_dir),
                            "effective_browser": resolve_browser_choice(
                                None,
                                state_dir=manager.state_dir,
                                require_chromium=False,
                            ),
                        }
                    )
                    return

                if path == "/api/v1/auth/status":
                    if not self._enforce_access(require_auth_if_intranet=True):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    check_reach = qs.get("check_reachability", ["0"])[0] in ("1", "true", "yes")
                    accts = manager.list_accounts_safe(is_loopback_client=self._client_is_loopback())
                    payload_auth = {
                        **auth_security_summary(state_dir=manager.state_dir),
                        "browsers": detect_installed_browsers(),
                        "account_count": len(accts.get("accounts") or []),
                        "default_account": accts.get("default_account"),
                    }
                    if check_reach:
                        payload_auth["reachability"] = probe_google_chat_reachability()
                    self._send_json(payload_auth)
                    return

                if path == "/setup":
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    reason = qs.get("reason", [""])[0]
                    acct_q = qs.get("account", [""])[0]
                    st = manager.status(is_loopback_client=self._client_is_loopback())
                    body = render_setup_html(
                        st,
                        reason=reason,
                        account=acct_q,
                        state_dir=manager.state_dir,
                    ).encode("utf-8")
                    self._send_bytes(HTTPStatus.OK, body, "text/html; charset=utf-8")
                    return

                if path == "/manifest.webmanifest":
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    manifest_body = (
                        json.dumps(build_manifest_json(), indent=2, ensure_ascii=False) + "\n"
                    ).encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.OK,
                        manifest_body,
                        "application/manifest+json; charset=utf-8",
                    )
                    return

                if path == "/sw.js":
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    self._send_bytes(
                        HTTPStatus.OK,
                        SERVICE_WORKER_JS.encode("utf-8"),
                        "application/javascript; charset=utf-8",
                        extra_headers={"Service-Worker-Allowed": "/"},
                    )
                    return

                if path == "/api/v1/app/status":
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    loopback = self._client_is_loopback()
                    st = find_installed_pwa_or_app(state_dir=manager.state_dir)
                    st["is_loopback_client"] = loopback
                    if loopback:
                        st["desktop_session"] = get_desktop_session_info()
                    else:
                        st["launch_path"] = None
                        st["shortcut_paths"] = []
                        st["state_path"] = ""
                    self._send_json(st)
                    return

                if path.startswith("/assets/"):
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    name = path[len("/assets/") :]
                    if "/" in name or "\\" in name or ".." in name or name not in _ALLOWED_ASSET_FILES:
                        self._send_json({"error": "Asset not found."}, status=HTTPStatus.NOT_FOUND)
                        return
                    asset_path = _ASSETS_DIR / name
                    if not asset_path.is_file():
                        self._send_json({"error": "Asset not found."}, status=HTTPStatus.NOT_FOUND)
                        return
                    ctype = mimetypes.guess_type(str(asset_path))[0] or "application/octet-stream"
                    self._send_bytes(HTTPStatus.OK, asset_path.read_bytes(), ctype)
                    return

                if path in ("/", "/index.html"):
                    if not self._enforce_access(require_auth_if_intranet=False):
                        return
                    loopback = self._client_is_loopback()
                    cfg = manager.load_config()
                    # For unauthenticated LAN page loads, avoid exposing detailed internal paths until unlocked
                    if not loopback and cfg.require_auth:
                        provided = _extract_bearer_token(self.headers)
                        authed = bool(cfg.bearer_token and provided and hmac.compare_digest(provided, cfg.bearer_token))
                    else:
                        authed = True
                    st = manager.status(is_loopback_client=loopback)
                    if not authed:
                        st["config_path"] = "(unlock with Bearer token)"
                        st["service_status"] = {}
                    body = render_dashboard_html(st).encode("utf-8")
                    self._send_bytes(HTTPStatus.OK, body, "text/html; charset=utf-8")
                    return

                self._send_json({"error": "Not found."}, status=HTTPStatus.NOT_FOUND)

            def _read_json_body(self) -> dict[str, Any] | None:
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    length = 0
                if length > 65536:
                    self._send_json({"error": "Payload too large."}, status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                    return None
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8") or "{}")
                    if not isinstance(body, dict):
                        raise ValueError("JSON body must be an object.")
                    return body
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                    self._send_json({"error": f"Invalid JSON body: {exc}"}, status=HTTPStatus.BAD_REQUEST)
                    return None

            def do_POST(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                if not self._enforce_http_security("POST", path):
                    return

                if path == "/api/v1/bridge/execute":
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Persistent browser bridge endpoints are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    status_code, res = manager.execute_bridge_op(body)
                    self._send_json(res, status=status_code)
                    return

                if path == "/api/v1/auth/focus-browser":
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Focusing browser windows is strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    res = bring_browser_window_to_front(
                        str(body.get("browser") or "") or None,
                        state_dir=manager.state_dir,
                        delegated=True,
                    )
                    self._send_json(res)
                    return

                if path == "/api/v1/auth/open-remote-debugging":
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Opening browser setup pages is strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    try:
                        res = open_remote_debugging_setup(
                            str(body.get("browser") or "") or None,
                            state_dir=manager.state_dir,
                            force_open=bool(body.get("force_open", False)),
                            delegated=True,
                        )
                        self._send_json(res)
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return

                if path == "/api/v1/auth/oauth-client":
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "OAuth client setup is strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    try:
                        store = manager.get_account_store()
                        res = setup_oauth_client(
                            store,
                            credentials_path=str(body.get("credentials_path") or "") or None,
                            client_id=str(body.get("client_id") or "") or None,
                            client_secret=str(body.get("client_secret") or "") or None,
                            project_id=str(body.get("project_id") or ""),
                            import_from_downloads=bool(body.get("import_from_downloads", False)),
                            open_console=bool(body.get("open_console", False)),
                            connect_immediately=False,
                            sync_antigravity_auth_json=False,
                            browser=str(body.get("browser") or "") or None,
                        )
                        self._send_json(res)
                    except (FileNotFoundError, ValueError) as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return

                if path == "/api/v1/auth/browser":
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Browser preference updates are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    try:
                        res = set_preferred_browser(
                            str(body.get("browser") or ""),
                            state_dir=manager.state_dir,
                        )
                        self._send_json({"status": "ok", **res})
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return

                if path in ("/api/v1/app/install", "/api/v1/app/dismiss-install", "/api/v1/app/open", "/api/v1/setup/launch"):
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Desktop app endpoints are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    if path == "/api/v1/setup/launch":
                        cfg = manager.load_config()
                        active_port = manager.bound_port or cfg.port
                        qs_parts: dict[str, str] = {}
                        if body.get("reason"):
                            qs_parts["reason"] = str(body["reason"])
                        if body.get("account"):
                            qs_parts["account"] = str(body["account"])
                        start_path = "/setup" + (f"?{urllib.parse.urlencode(qs_parts)}" if qs_parts else "")
                        res = open_dashboard_window(
                            port=active_port,
                            state_dir=manager.state_dir,
                            start_path=start_path,
                            prefer_installed=False,
                            delegated=True,
                            hosting_manager=manager,
                            browser=str(body.get("browser") or "") or None,
                        )
                        self._send_json(res)
                        return
                    if path == "/api/v1/app/install":
                        cfg = manager.load_config()
                        active_port = manager.bound_port or cfg.port
                        res = install_local_desktop_app(
                            port=active_port,
                            state_dir=manager.state_dir,
                            create_desktop_shortcut=bool(body.get("create_desktop_shortcut", True)),
                            browser=str(body.get("browser") or "") or None,
                        )
                        status_code = HTTPStatus.OK if res.get("installed") else HTTPStatus.BAD_REQUEST
                        self._send_json(res, status=status_code)
                        return
                    if path == "/api/v1/app/dismiss-install":
                        st = dismiss_app_install_prompt(
                            state_dir=manager.state_dir,
                            dismissed=bool(body.get("dismissed", True)),
                        )
                        self._send_json({"status": "ok", "app": st})
                        return
                    if path == "/api/v1/app/open":
                        cfg = manager.load_config()
                        active_port = manager.bound_port or cfg.port
                        res = open_dashboard_window(
                            port=active_port,
                            state_dir=manager.state_dir,
                            start_path=str(body.get("start_path") or "/"),
                            prefer_installed=bool(body.get("prefer_installed", True)),
                            delegated=True,
                            hosting_manager=manager,
                            browser=str(body.get("browser") or "") or None,
                        )
                        self._send_json(res)
                        return

                if path in ("/api/v1/sync", "/api/v1/messages/send"):
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Sync and message send endpoints are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    try:
                        if path == "/api/v1/sync":
                            res = manager.start_sync_job(
                                account=str(body.get("account") or "") or None,
                                space=str(body.get("space") or "") or None,
                                all_accounts=bool(body.get("all_accounts", False)),
                                max_messages=int(body.get("max_messages", 100) or 100),
                            )
                            self._send_json(res)
                            return
                        if path == "/api/v1/messages/send":
                            res = manager.send_message_safe(
                                space=str(body.get("space") or ""),
                                text=str(body.get("text") or ""),
                                account=str(body.get("account") or "") or None,
                                thread_name=str(body.get("thread_name") or "") or None,
                                thread_key=str(body.get("thread_key") or "") or None,
                                dry_run=bool(body.get("dry_run", True)),
                            )
                            self._send_json(res)
                            return
                    except LookupError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                        return
                    except PermissionError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.FORBIDDEN)
                        return
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                        return
                    except RuntimeError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.CONFLICT)
                        return

                if path in (
                    "/api/v1/accounts/connect",
                    "/api/v1/accounts/refresh",
                    "/api/v1/accounts/action",
                ):
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Account management endpoints are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    try:
                        if path == "/api/v1/accounts/connect":
                            res = manager.start_connect_account_job(
                                alias=str(body.get("alias") or ""),
                                mode=str(body.get("mode") or "web"),
                                label=str(body.get("label") or ""),
                                authuser=int(body.get("authuser", 0) or 0),
                                make_default=bool(body.get("make_default", False)),
                                timeout_seconds=int(body.get("timeout_seconds", 180) or 180),
                                browser=str(body.get("browser") or "") or None,
                            )
                            self._send_json(res)
                            return
                        if path == "/api/v1/accounts/refresh":
                            acct_name = body.get("account") or body.get("alias")
                            res = manager.start_refresh_account_job(
                                account=str(acct_name) if acct_name else None,
                                timeout_seconds=int(body.get("timeout_seconds", 45) or 45),
                            )
                            self._send_json(res)
                            return
                        if path == "/api/v1/accounts/action":
                            acct_name = str(body.get("account") or body.get("alias") or "")
                            res = manager.perform_account_action(
                                action=str(body.get("action") or ""),
                                account=acct_name,
                                label=str(body.get("label") or ""),
                            )
                            self._send_json(res)
                            return
                    except LookupError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                        return
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                        return
                    except RuntimeError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.CONFLICT)
                        return

                if path != "/api/v1/hosting":
                    self._send_json({"error": "Not found."}, status=HTTPStatus.NOT_FOUND)
                    return

                if not self._enforce_access(require_auth_if_intranet=True):
                    return

                body = self._read_json_body()
                if body is None:
                    return

                loopback = self._client_is_loopback()
                action = str(body.get("action") or "").strip().lower()
                mode_req = str(body.get("mode") or "").strip().lower()
                rebind_needed = False
                prev_cfg = manager.load_config()

                if action == "reveal_token":
                    if not loopback:
                        self._send_json(
                            {"error": "Token reveal is strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    self._send_json(manager._reveal_token_loopback())
                    return

                if action == "rotate_token":
                    st = manager.rotate_token(sync_server_manager=False)
                    st["is_loopback_client"] = loopback
                    self._send_json({"status": "ok", "hosting": st})
                    return

                if action == "enable_intranet" or mode_req == "intranet":
                    req_auth = bool(body.get("require_auth", prev_cfg.require_auth))
                    st = manager.enable_intranet(
                        require_auth=req_auth,
                        rebind=False,
                        sync_server_manager=True,
                    )
                    st["is_loopback_client"] = loopback
                    rebind_default = bool(manager.bound_port and manager.bound_port == prev_cfg.port)
                    rebind_needed = prev_cfg.bind_host != "0.0.0.0" and bool(body.get("rebind", rebind_default))
                    self._send_json({"status": "ok", "hosting": st, "rebind_scheduled": rebind_needed})
                    if rebind_needed and manager.bound_port:
                        manager._schedule_rebind(manager.bound_port)
                    return

                if action == "disable_intranet" or mode_req == "local_only":
                    st = manager.disable_intranet(rebind=False, sync_server_manager=True)
                    st["is_loopback_client"] = loopback
                    rebind_default = bool(manager.bound_port and manager.bound_port == prev_cfg.port)
                    rebind_needed = prev_cfg.bind_host != "127.0.0.1" and bool(body.get("rebind", rebind_default))
                    self._send_json({"status": "ok", "hosting": st, "rebind_scheduled": rebind_needed})
                    if rebind_needed and manager.bound_port:
                        manager._schedule_rebind(manager.bound_port)
                    return

                if "require_auth" in body and not action and not mode_req:
                    cfg = manager.load_config()
                    cfg.require_auth = bool(body["require_auth"])
                    if cfg.mode == "intranet" and cfg.require_auth and not cfg.bearer_token:
                        cfg.bearer_token = generate_bearer_token()
                    manager.save_config(cfg)
                    st = manager.status(is_loopback_client=loopback)
                    self._send_json({"status": "ok", "hosting": st})
                    return

                if action == "status" or (not action and not mode_req):
                    self._send_json({"status": "ok", "hosting": manager.status(is_loopback_client=loopback)})
                    return

                self._send_json(
                    {
                        "error": (
                            f"Unsupported action/mode. Use action='enable_intranet'|'disable_intranet'|"
                            f"'rotate_token'|'reveal_token'|'status' or mode='local_only'|'intranet'."
                        )
                    },
                    status=HTTPStatus.BAD_REQUEST,
                )

        return _Handler

    def start(
        self,
        *,
        port: int | None = None,
        bind_host: str | None = None,
        sync_server_manager: bool = True,
    ) -> dict[str, Any]:
        """Start the Sanctuary Status & Hosting Dashboard HTTP server in a background thread."""
        with self._lock:
            if self.is_running:
                return self.status()
            cfg = self.load_config()
            if port is not None:
                target_port = int(port)
                if target_port > 0 and target_port != cfg.port:
                    cfg.port = target_port
                    self.save_config(cfg)
            else:
                target_port = cfg.port
            target_host = bind_host or cfg.bind_host
            handler_cls = self._build_handler()
            from .lan_share import wrap_handler_with_lan_share

            def _lan_state(_h: Any) -> dict[str, Any]:
                c = self.load_config()
                mode_v = c.get("mode") if isinstance(c, dict) else getattr(c, "mode", "local_only")
                req_v = c.get("require_auth", True) if isinstance(c, dict) else getattr(c, "require_auth", True)
                tok_v = c.get("bearer_token", "") if isinstance(c, dict) else getattr(c, "bearer_token", "")
                port_v = self._bound_port or (c.get("port") if isinstance(c, dict) else getattr(c, "port", target_port))
                return {
                    "intranet_enabled": str(mode_v or "local_only") == "intranet" or target_host in ("0.0.0.0", "::"),
                    "require_auth": bool(req_v),
                    "bearer_token": str(tok_v or "").strip(),
                    "port": int(port_v or target_port),
                }

            handler_cls = wrap_handler_with_lan_share(
                handler_cls,
                service_name=SERVICE_NAME,
                local_hostname=LOCAL_HOSTNAME,
                get_state_fn=_lan_state,
            )
            from .lan_share import bind_http_server_with_fallback

            httpd, _actual_p, _fell_back = bind_http_server_with_fallback(
                _SanctuaryHTTPServer, target_host, target_port, handler_cls
            )
            actual_host, actual_port = httpd.server_address[0], int(httpd.server_address[1])
            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.15},
                daemon=True,
                name=f"roshi-hosting-{SERVICE_ID}",
            )
            thread.start()
            self._server = httpd
            self._thread = thread
            self._bound_host = str(actual_host)
            self._bound_port = actual_port

        if sync_server_manager:
            self._sync_server_manager(cfg, async_call=True)
        return self.status()

    def stop(self) -> dict[str, Any]:
        """Stop any running in-process Sanctuary Status & Hosting Dashboard server."""
        try:
            self._cdp_bridge.close()
        except Exception:
            pass
        with self._lock:
            srv = self._server
            thr = self._thread
            self._server = None
            self._thread = None
            self._bound_host = None
            self._bound_port = None

        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        if thr is not None and thr.is_alive() and thr is not threading.current_thread():
            thr.join(timeout=2.0)

        # Also clean up detached background PID if present
        self.stop_background_process()
        return self.status()

    def start_background_process(self, *, port: int | None = None) -> dict[str, Any]:
        """Spawn a detached CLI `hosting serve` process and record its PID in `<state_dir>/hosting.pid`."""
        cfg = self.load_config()
        target_port = int(port) if port is not None else cfg.port
        if target_port != cfg.port and target_port > 0:
            cfg.port = target_port
            self.save_config(cfg)

        _launch_py = sys.executable
        _brand_env: dict[str, str] = {}
        try:
            from .process_identity import ensure_branded_launcher as _ebl
            _vd = Path(sys.executable).resolve().parent.parent
            if not (_vd / "pyvenv.cfg").exists():
                _cand = Path.home() / ".cache" / "roshi-google-chat-mcp" / "venv"
                if (_cand / "pyvenv.cfg").exists():
                    _vd = _cand
            _logo = Path(__file__).resolve().parent.parent / "assets" / "logo.png"
            _bexe, _benv = _ebl(plugin_id="roshi-google-chat-mcp", display_name="Roshi's Google Chat MCP", venv_dir=_vd, logo_png_path=_logo if _logo.exists() else None)
            if _bexe.exists():
                _launch_py = str(_bexe)
                _brand_env.update(_benv)
        except Exception:
            pass
        cmd = [_launch_py, "-m", f"{PACKAGE_NAME}.cli", "hosting", "serve", "--port", str(target_port)]
        creationflags = 0
        _env = os.environ.copy()
        _env.update(_brand_env)
        popen_kwargs: dict[str, Any] = {
            "env": _env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
        }
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
                subprocess, "DETACHED_PROCESS", 0
            )
            popen_kwargs["creationflags"] = creationflags
        else:
            popen_kwargs["start_new_session"] = True

        self.state_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(cmd, **popen_kwargs)
        self.pid_path.write_text(f"{proc.pid}\n", encoding="utf-8")
        st = self.status()
        st["background_pid"] = proc.pid
        st["running"] = True
        return st

    def stop_background_process(self) -> bool:
        """Stop any detached background process recorded in `<state_dir>/hosting.pid`."""
        pid_file = self.pid_path
        if not pid_file.is_file():
            return False
        stopped = False
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            if pid > 0 and pid != os.getpid():
                try:
                    os.kill(pid, signal.SIGTERM)
                    stopped = True
                except OSError:
                    pass
        except (OSError, ValueError):
            pass
        try:
            pid_file.unlink(missing_ok=True)
        except OSError:
            pass
        return stopped

    def serve_forever(self, *, port: int | None = None) -> None:
        """Run the Sanctuary Status & Hosting Dashboard server in the foreground until Ctrl+C."""
        st = self.start(port=port, sync_server_manager=True)
        print(
            f"[{SERVICE_ID}] Sanctuary Hosting Dashboard active ({st['mode']}) -> {CANONICAL_URL}",
            file=sys.stderr,
        )
        if st["mode"] == "intranet" and st["lan_urls"]:
            print(f"[{SERVICE_ID}] LAN URLs: {', '.join(st['lan_urls'])}", file=sys.stderr)
        try:
            while self.is_running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def serve_mcp_http(
        self,
        mcp_server: Any,
        *,
        port: int | None = None,
        dashboard_port: int | None = None,
        streamable_http_path: str = "/mcp",
        start_dashboard: bool = True,
    ) -> None:
        """Run the MCP server over Streamable HTTP transport for local/LAN MCP clients."""
        cfg = self.load_config()
        mcp_port = int(port) if port is not None else cfg.mcp_http_port
        if mcp_port != cfg.mcp_http_port and mcp_port > 0:
            cfg.mcp_http_port = mcp_port
            self.save_config(cfg)

        if start_dashboard and not self.is_running:
            self.start(port=dashboard_port, sync_server_manager=True)

        bind_host = cfg.bind_host
        print(
            f"[{SERVICE_ID}] Starting Streamable HTTP MCP ({cfg.mode}) on {bind_host}:{mcp_port}{streamable_http_path} "
            f"(Dashboard: {CANONICAL_URL})",
            file=sys.stderr,
        )
        try:
            mcp_server.run(
                transport="streamable-http",
                host=bind_host,
                port=mcp_port,
                streamable_http_path=streamable_http_path,
            )
        finally:
            if start_dashboard:
                self.stop()


# Module-level default singleton & convenience functions
_DEFAULT_MANAGER = HostingManager()


def get_hosting_manager() -> HostingManager:
    return _DEFAULT_MANAGER


def hosting_status() -> dict[str, Any]:
    return _DEFAULT_MANAGER.status()


def start_hosting_server(*, port: int | None = None, sync_server_manager: bool = True) -> dict[str, Any]:
    return _DEFAULT_MANAGER.start(port=port, sync_server_manager=sync_server_manager)


def stop_hosting_server() -> dict[str, Any]:
    return _DEFAULT_MANAGER.stop()


def enable_intranet(*, require_auth: bool = True, port: int | None = None) -> dict[str, Any]:
    return _DEFAULT_MANAGER.enable_intranet(require_auth=require_auth, port=port)


def disable_intranet() -> dict[str, Any]:
    return _DEFAULT_MANAGER.disable_intranet()


def rotate_token() -> dict[str, Any]:
    return _DEFAULT_MANAGER.rotate_token()


def serve_mcp_http(
    mcp_server: Any,
    *,
    port: int | None = None,
    dashboard_port: int | None = None,
    streamable_http_path: str = "/mcp",
    start_dashboard: bool = True,
) -> None:
    _DEFAULT_MANAGER.serve_mcp_http(
        mcp_server,
        port=port,
        dashboard_port=dashboard_port,
        streamable_http_path=streamable_http_path,
        start_dashboard=start_dashboard,
    )
