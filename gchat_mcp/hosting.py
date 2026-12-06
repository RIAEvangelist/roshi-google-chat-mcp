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
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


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


def _default_service_metadata() -> dict[str, Any]:
    """Collect safe service metadata without ever touching secrets, tokens, or message bodies."""
    try:
        from .auth import AccountStore
        from .policy import PrivacyPolicy
        from .vault import ChatVault
        from .watcher import ChatWatchEngine

        policy = PrivacyPolicy()
        store = AccountStore()
        accounts = store.list_accounts()
        webhooks = store.list_webhooks()
        vault = ChatVault(policy=policy)
        vstats = vault.stats()
        watcher = ChatWatchEngine(client=None, vault=vault, policy=policy)  # type: ignore[arg-type]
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


class _SanctuaryHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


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
    }}
    .card h2 {{
      margin: 0 0 12px;
      font-size: 1.02rem;
      color: var(--gold);
      letter-spacing: 0.02em;
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
    }}
    .metric-label {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
    .metric-val {{ font-size: 1.65rem; font-weight: 700; color: var(--text); margin-top: 4px; }}
    .metric-note {{ font-size: 0.82rem; color: var(--muted); margin-top: 4px; }}
    .two-col {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 18px; margin-bottom: 20px; }}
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
      font-family: var(--mono);
      font-size: 0.82rem;
      color: #cfe7ff;
      margin: 10px 0 0;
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
    footer {{ text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 26px; }}
  </style>
</head>
<body>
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

    <footer>
      Roshi Sanctuary Hosting · Strictly Local-Only by Default · Controlled via <a href="{sm_url}">Roshi Server Manager</a>
    </footer>
  </div>
  <div id="toast" class="toast"></div>

  <script>
    let currentState = {initial_json};
    let sessionToken = sessionStorage.getItem("roshi_hosting_bearer") || "";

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
    }});

    render(currentState);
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
        status_provider: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self._explicit_state_dir = Path(state_dir).expanduser() if state_dir is not None else None
        self._status_provider = status_provider or _default_service_metadata
        self._lock = threading.RLock()
        self._server: _SanctuaryHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._bound_host: str | None = None
        self._bound_port: int | None = None
        self._last_sm_result: dict[str, Any] | None = None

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

                if path in ("/api/v1/app/install", "/api/v1/app/dismiss-install", "/api/v1/app/open"):
                    if not self._client_is_loopback():
                        self._send_json(
                            {"error": "Desktop app endpoints are strictly restricted to local loopback requests."},
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    if path == "/api/v1/app/install":
                        cfg = manager.load_config()
                        active_port = manager.bound_port or cfg.port
                        res = install_local_desktop_app(
                            port=active_port,
                            state_dir=manager.state_dir,
                            create_desktop_shortcut=bool(body.get("create_desktop_shortcut", True)),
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
                        )
                        self._send_json(res)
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
            httpd = _SanctuaryHTTPServer((target_host, target_port), handler_cls)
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

        cmd = [sys.executable, "-m", f"{PACKAGE_NAME}.cli", "hosting", "serve", "--port", str(target_port)]
        creationflags = 0
        popen_kwargs: dict[str, Any] = {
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
