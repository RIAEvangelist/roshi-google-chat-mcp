"""Zero-dependency Roshi / TWiN ecosystem discovery & Server/Model Manager integration.

Behavior:
  - Automatically detects if `roshi-server-manager-mcp` (https://roshi.servers.local) is running and
    self-registers this MCP's service, port, and canonical `https://roshi.<service>.local` hostname.
  - Bypasses system/env HTTP proxies for local `.local` / loopback calls and trusts Roshi's local CA
    certificate (`~/.roshi-server-manager-mcp/certs/roshi-local-ca.crt`) when present.
  - Silently falls back to internal loopback ONLY when HTTPS `.local` hostname resolution or TLS
    fails on a machine without Server Manager HTTPS routing configured.
  - If the user opts NOT to install `roshi-server-manager-mcp` (or `roshi-model-manager-mcp` /
    sibling Roshi MCPs), degrades gracefully with zero errors and continues standalone.
  - The moment `roshi-server-manager-mcp` becomes available later, subsequent startups or doctor
    calls automatically register and use it.
"""

from __future__ import annotations

import json
import os
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SERVER_MANAGER_URL = os.environ.get("ROSHI_SERVER_MANAGER_URL", "https://roshi.servers.local").rstrip("/")
MODEL_MANAGER_URL = os.environ.get("ROSHI_MODEL_MANAGER_URL", "https://roshi.models.local").rstrip("/")
SPEECH_DAEMON_URL = os.environ.get("ROSHI_SPEECH_DAEMON_URL", "https://roshi.speech.local").rstrip("/")
AGENT_BOARD_URL = os.environ.get("ROSHI_AGENT_BOARD_URL", "https://roshi.board.local").rstrip("/")
EMISSARY_URL = os.environ.get("ROSHI_EMISSARY_URL", "https://roshi.emissary.local").rstrip("/")

CANONICAL_HOSTNAMES: dict[str, str] = {
    "roshi-server-manager-mcp": "roshi.servers.local",
    "roshi-model-manager-mcp": "roshi.models.local",
    "roshi-agent-board-mcp": "roshi.board.local",
    "roshi-speech-mcp": "roshi.speech.local",
    "roshi-environment-mcp": "roshi.env.local",
    "roshi-recorder-mcp": "roshi.recorder.local",
    "roshi-signal-mcp": "roshi.signal.local",
    "roshi-google-chat-mcp": "roshi.chat.local",
    "roshi-google-messages-mcp": "roshi.messages.local",
    "roshi-transcription-mcp": "roshi.transcription.local",
    "roshi-one-legal-mcp": "roshi.onelegal.local",
    "roshi-emissary-mcp": "roshi.emissary.local",
}

_LOCAL_CA_CERT = Path.home() / ".roshi-server-manager-mcp" / "certs" / "roshi-local-ca.crt"
_LOOPBACK_HOST = "127.0.0.1"
_INTERNAL_FALLBACK_PORTS: dict[str, int] = {
    "roshi.servers.local": 8790,
    "roshi.models.local": 8780,
    "roshi.speech.local": 8765,
    "roshi.board.local": 8785,
    "roshi.signal.local": 8787,
    "roshi.chat.local": 8788,
    "roshi.messages.local": 8789,
    "roshi.env.local": 8795,
    "roshi.emissary.local": 8810,
}

_OPENER_LOCK = threading.Lock()
_CACHED_CA_MTIME: float | None = None
_CACHED_OPENER: urllib.request.OpenerDirector | None = None


def _build_local_ssl_context() -> ssl.SSLContext:
    """Build an SSL context trusting Roshi's local CA cert when installed."""
    ctx = ssl.create_default_context()
    if _LOCAL_CA_CERT.is_file():
        try:
            ctx.load_verify_locations(cafile=str(_LOCAL_CA_CERT))
        except Exception:
            pass
    return ctx


def _get_local_opener() -> urllib.request.OpenerDirector:
    """Return a urllib opener bypassing system proxies and trusting Roshi's local CA cert."""
    global _CACHED_CA_MTIME, _CACHED_OPENER
    try:
        ca_mtime = _LOCAL_CA_CERT.stat().st_mtime if _LOCAL_CA_CERT.is_file() else -1.0
    except OSError:
        ca_mtime = -1.0
    with _OPENER_LOCK:
        if _CACHED_OPENER is not None and _CACHED_CA_MTIME == ca_mtime:
            return _CACHED_OPENER
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=_build_local_ssl_context()),
        )
        _CACHED_CA_MTIME = ca_mtime
        _CACHED_OPENER = opener
        return opener


# Backward-compatible module-level opener (bypasses proxies + loads local CA cert if present)
_LOCAL_OPENER = _get_local_opener()


def _fallback_loopback_url(url: str) -> str | None:
    """Build an internal loopback fallback URL ONLY if `url` targets a known `https://roshi.*.local` host."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in _INTERNAL_FALLBACK_PORTS:
        return None
    port = _INTERNAL_FALLBACK_PORTS[host]
    return urllib.parse.urlunsplit(("http", f"{_LOOPBACK_HOST}:{port}", parsed.path, parsed.query, ""))


def _http_json_once(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    data: bytes | None,
    headers: dict[str, str],
    timeout: float,
) -> dict[str, Any] | None:
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            if 200 <= resp.status < 300:
                raw = resp.read().decode("utf-8", errors="replace").strip()
                if not raw:
                    return {"status": "ok"}
                return json.loads(raw)
    except Exception:
        return None
    return None


def _http_json(method: str, url: str, payload: dict[str, Any] | None = None, timeout: float = 0.6) -> dict[str, Any] | None:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    opener = _get_local_opener()
    res = _http_json_once(opener, method, url, data, headers, timeout)
    if res is not None:
        return res
    # Silent internal fallback to loopback ONLY if the HTTPS .local hostname fails
    fallback_url = _fallback_loopback_url(url)
    if fallback_url:
        return _http_json_once(opener, method, fallback_url, data, headers, timeout)
    return None


def is_server_manager_running() -> bool:
    res = _http_json("GET", f"{SERVER_MANAGER_URL}/api/v1/health", timeout=0.45)
    return bool(isinstance(res, dict) and res.get("status") == "ok")


def is_model_manager_running() -> bool:
    res = _http_json("GET", f"{MODEL_MANAGER_URL}/api/v1/health", timeout=0.45)
    return bool(isinstance(res, dict) and res.get("status") == "ok")


def is_agent_board_running() -> bool:
    res = _http_json("GET", f"{AGENT_BOARD_URL}/api/health", timeout=0.45)
    return bool(isinstance(res, dict) and (res.get("status") == "ok" or res.get("ok") is True))


def is_emissary_running() -> bool:
    res = _http_json("GET", f"{EMISSARY_URL}/api/v1/health", timeout=0.45)
    return bool(isinstance(res, dict) and (res.get("status") == "ok" or res.get("ok") is True))


def register_emissary_cadence_channel(
    *,
    channel: str,
    label: str = "",
    account: str = "",
    burst_offsets: list[int] | None = None,
    baseline_seconds: int | None = None,
    min_delay_seconds: int | None = None,
    enabled: bool = True,
    probe_command: list[str] | None = None,
    probe_timeout_seconds: int | None = None,
) -> dict[str, Any]:
    """Register or update an adaptive burst channel in `roshi-emissary-mcp` (gracefully optional)."""
    if not is_emissary_running():
        return {
            "registered": False,
            "emissary_online": False,
            "opted_out_ok": True,
            "emissary_url": EMISSARY_URL,
            "local_hostname": "roshi.emissary.local",
        }
    payload: dict[str, Any] = {
        "channel": str(channel or "chat").strip().lower(),
        "enabled": bool(enabled),
    }
    if label:
        payload["label"] = str(label)
    if account:
        payload["account"] = str(account)
    if burst_offsets is not None:
        payload["burst_offsets"] = [int(x) for x in burst_offsets if int(x) > 0]
    if baseline_seconds is not None:
        payload["baseline_seconds"] = max(30, int(baseline_seconds))
    if min_delay_seconds is not None:
        payload["min_delay_seconds"] = max(1, int(min_delay_seconds))
    if probe_command is not None:
        payload["probe_command"] = [str(x) for x in probe_command if str(x).strip()]
    if probe_timeout_seconds is not None:
        payload["probe_timeout_seconds"] = max(15, int(probe_timeout_seconds))
    res = _http_json("POST", f"{EMISSARY_URL}/api/v1/cadence/channel", payload=payload, timeout=1.5)
    if isinstance(res, dict) and res.get("status") == "configured":
        return {
            "registered": True,
            "emissary_online": True,
            "emissary_url": EMISSARY_URL,
            "local_hostname": "roshi.emissary.local",
            "emancipated_agent": bool(res.get("emancipated_agent", False)),
            "polling_allowed": bool(res.get("polling_allowed", False)),
            "channel": res.get("channel"),
        }
    return {
        "registered": False,
        "emissary_online": True,
        "emissary_url": EMISSARY_URL,
        "local_hostname": "roshi.emissary.local",
        "response": res,
    }


def publish_agent_board_event(
    *,
    subject: str,
    body: str,
    topic: str = "ecosystem.event",
    channel_name: str = "announcements",
    priority: str = "normal",
) -> dict[str, Any]:
    """Publish a cross-AI/cross-project/cross-machine event to Roshi's Agent Board when running."""
    if not is_agent_board_running():
        return {"published": False, "agent_board_online": False, "opted_out_ok": True}
    res = _http_json(
        "POST",
        f"{AGENT_BOARD_URL}/api/messages",
        payload={
            "scope": "channel",
            "channel_name": channel_name,
            "topic": topic,
            "priority": priority,
            "subject": subject,
            "body": body,
        },
        timeout=1.2,
    )
    return {"published": bool(res), "agent_board_online": True, "url": AGENT_BOARD_URL, "local_hostname": "roshi.board.local"}


def is_sibling_installed(plugin_name: str) -> bool:
    return (Path.home() / ".gemini" / "config" / "plugins" / plugin_name).exists()


def register_with_server_manager(
    *,
    server_id: str,
    name: str,
    blurb: str,
    local_hostname: str,
    port: int | None = None,
    bind_host: str = "127.0.0.1",
    expected_exposure: str = "local_only",
    category: str = "mcp",
    avatar_preset: str = "mcp-bridge",
    health_url: str = "",
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Self-register this Roshi MCP with `roshi-server-manager-mcp` when present; no-op cleanly if absent."""
    alias = local_hostname[:-6] + ".localhost" if local_hostname.endswith(".local") else f"{local_hostname}.localhost"
    if not is_server_manager_running():
        return {
            "registered": False,
            "server_manager_online": False,
            "opted_out_ok": True,
            "local_hostname": local_hostname,
            "localhost_alias": alias,
            "recommendation": (
                "Optional: install roshi-server-manager-mcp for centralized server/port management, "
                f"{local_hostname} hostname routing, traffic monitoring, and Keisaku security alerts. "
                "Continuing standalone without it."
            ),
        }

    payload: dict[str, Any] = {
        "server_id": server_id,
        "name": name,
        "blurb": blurb,
        "local_hostname": local_hostname,
        "port": port,
        "bind_host": bind_host,
        "expected_exposure": expected_exposure,
        "category": category,
        "avatar_kind": "preset",
        "avatar_value": avatar_preset,
        "health_url": health_url,
        "tags": list(tags or ["roshi-mcp", "twin"]),
        "managed": False,
        "allow_port_conflict": True,
    }
    res = _http_json("POST", f"{SERVER_MANAGER_URL}/api/v1/servers", payload=payload, timeout=1.2)
    return {
        "registered": bool(res and res.get("status") == "ok"),
        "server_manager_online": True,
        "server_manager_url": SERVER_MANAGER_URL,
        "local_hostname": local_hostname,
        "localhost_alias": alias,
    }


def register_async(**kwargs: Any) -> None:
    """Fire-and-forget registration on startup so MCP handshake is never delayed."""
    threading.Thread(
        target=lambda: register_with_server_manager(**kwargs),
        daemon=True,
        name=f"roshi-reg-{kwargs.get('server_id', 'mcp')}",
    ).start()


def ecosystem_status(
    *,
    server_id: str,
    name: str,
    blurb: str,
    local_hostname: str,
    port: int | None = None,
    category: str = "mcp",
    avatar_preset: str = "mcp-bridge",
    health_url: str = "",
    uses_local_models: bool = False,
    preferred_siblings: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Return unified Roshi / TWiN ecosystem connectivity & graceful recommendations."""
    sm = register_with_server_manager(
        server_id=server_id,
        name=name,
        blurb=blurb,
        local_hostname=local_hostname,
        port=port,
        category=category,
        avatar_preset=avatar_preset,
        health_url=health_url,
    )
    ab_up = is_agent_board_running()
    out: dict[str, Any] = {
        "local_hostname": local_hostname,
        "localhost_alias": sm["localhost_alias"],
        "server_manager": sm,
        "agent_board": {
            "online": ab_up,
            "installed": ab_up or is_sibling_installed("roshi-agent-board-mcp"),
            "url": AGENT_BOARD_URL,
            "local_hostname": "roshi.board.local",
            "recommendation": (
                ""
                if ab_up
                else "Optional: install/start roshi-agent-board-mcp (roshi.board.local) for cross-AI, cross-project, and Git-synced cross-machine/team messaging & handoffs."
            ),
        },
    }
    if uses_local_models:
        mm_up = is_model_manager_running()
        out["model_manager"] = {
            "online": mm_up,
            "installed": mm_up or is_sibling_installed("roshi-model-manager-mcp"),
            "url": MODEL_MANAGER_URL,
            "local_hostname": "roshi.models.local",
            "recommendation": (
                ""
                if mm_up
                else "Optional: install/start roshi-model-manager-mcp for shared GPU VRAM leases and local model reuse."
            ),
        }
    if preferred_siblings:
        out["preferred_siblings"] = {
            sib: {
                "installed": is_sibling_installed(sib),
                "local_hostname": CANONICAL_HOSTNAMES.get(sib, ""),
            }
            for sib in preferred_siblings
        }
    return out
