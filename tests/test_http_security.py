"""HTTP/HTTPS security regression tests for Roshi's Google Chat MCP."""

from __future__ import annotations

import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import pytest

from gchat_mcp import hosting
from gchat_mcp.lan_share import (
    evaluate_http_security,
    is_allowed_host_header,
    is_allowed_request_origin,
)


def _raw_http(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=dict(headers or {}))
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
    finally:
        conn.close()


def test_http_security_unit_helpers() -> None:
    assert is_allowed_host_header("127.0.0.1:8788", local_hostname="roshi.chat.local") is True
    assert is_allowed_host_header("roshi.chat.local", local_hostname="roshi.chat.local") is True
    assert is_allowed_host_header("roshi.chat.localhost", local_hostname="roshi.chat.local") is True
    assert is_allowed_host_header("evil.example:9999", local_hostname="roshi.chat.local") is False

    assert is_allowed_request_origin("https://ai.precrisis.ai", path="/api/v1/health", local_hostname="roshi.chat.local") is True
    assert is_allowed_request_origin("https://app.bosslibraries.com", path="/api/v1/health", local_hostname="roshi.chat.local") is True
    assert is_allowed_request_origin("https://sub.thewizardnexus.com", path="/api/v1/health", local_hostname="roshi.chat.local") is True
    assert is_allowed_request_origin("https://ai.precrisis.ai", path="/api/v1/hosting", local_hostname="roshi.chat.local") is False
    assert is_allowed_request_origin("https://evil.example", path="/api/v1/health", local_hostname="roshi.chat.local") is False

    sec = evaluate_http_security("GET", "/api/v1/health", {"Host": "evil.example:9999"}, local_hostname="roshi.chat.local")
    assert sec["allowed"] is False and sec["status"] == 421


def test_gchat_http_security_live_wrapped_and_native(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROSHI_SERVER_MANAGER_AUTO_REGISTER", "0")
    mgr = hosting.HostingManager(
        state_dir=tmp_path,
        status_provider=lambda: {"accounts_count": 0, "privacy_locked": True, "redaction_enabled": True},
    )
    with mock.patch.object(hosting, "register_async", lambda **kw: None):
        mgr.start(port=0, bind_host="127.0.0.1", sync_server_manager=False)
    port = int(mgr.bound_port or 0)
    assert port > 0
    try:
        # 1. Host DNS-rebinding protection -> 421 + nosniff
        st, hdrs, _ = _raw_http(port, "GET", "/api/v1/health", headers={"Host": "evil.example:9999", "Connection": "close"})
        assert st == 421
        assert hdrs.get("x-content-type-options") == "nosniff"

        st_lh, hdr_lh, _ = _raw_http(port, "GET", "/api/v1/health", headers={"Host": "roshi.chat.local", "Connection": "close"})
        assert st_lh == 200
        assert hdr_lh.get("x-content-type-options") == "nosniff"

        # 2. Cross-origin / Referer / Sec-Fetch-Site mutating POST -> 403 and NO state mutation
        assert mgr.load_config().mode == "local_only"
        for bad_hdrs in (
            {"Origin": "https://evil.example"},
            {"Referer": "https://evil.example/csrf.html"},
            {"Sec-Fetch-Site": "cross-site"},
        ):
            st_c, hdr_c, _ = _raw_http(
                port,
                "POST",
                "/api/v1/hosting",
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Content-Type": "application/json",
                    "Connection": "close",
                    **bad_hdrs,
                },
                body=json.dumps({"action": "enable_intranet"}).encode("utf-8"),
            )
            assert st_c == 403
            assert hdr_c.get("x-content-type-options") == "nosniff"
            assert mgr.load_config().mode == "local_only"

        # 3. Chrome PNA OPTIONS preflight rejection
        st_pna, hdr_pna, _ = _raw_http(
            port,
            "OPTIONS",
            "/api/v1/health",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": "https://evil.example",
                "Access-Control-Request-Private-Network": "true",
                "Connection": "close",
            },
        )
        assert st_pna == 403
        assert "access-control-allow-origin" not in hdr_pna
        assert "access-control-allow-private-network" not in hdr_pna
        assert hdr_pna.get("x-content-type-options") == "nosniff"

        st_pna_ok, hdr_pna_ok, _ = _raw_http(
            port,
            "OPTIONS",
            "/api/v1/health",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": "https://ai.precrisis.ai",
                "Access-Control-Request-Private-Network": "true",
                "Connection": "close",
            },
        )
        assert st_pna_ok == 204
        assert hdr_pna_ok.get("access-control-allow-origin") == "https://ai.precrisis.ai"
        assert hdr_pna_ok.get("access-control-allow-private-network") == "true"
        assert hdr_pna_ok.get("x-content-type-options") == "nosniff"

        # 4. Valid loopback GET & POST succeed with nosniff
        st_root, hdr_root, _ = _raw_http(port, "GET", "/", headers={"Host": f"127.0.0.1:{port}", "Connection": "close"})
        assert st_root == 200
        assert hdr_root.get("x-content-type-options") == "nosniff"

        with mock.patch.object(hosting, "register_async", lambda **kw: None):
            st_ok, hdr_ok, raw_ok = _raw_http(
                port,
                "POST",
                "/api/v1/hosting",
                headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json", "Connection": "close"},
                body=json.dumps({"action": "enable_intranet", "require_auth": True, "rebind": False}).encode("utf-8"),
            )
        assert st_ok == 200
        assert hdr_ok.get("x-content-type-options") == "nosniff"
        assert json.loads(raw_ok)["hosting"]["mode"] == "intranet"

        # 5. LAN Bearer auth works cleanly in intranet mode
        tok = mgr.load_config().bearer_token
        assert _raw_http(port, "GET", "/api/v1/hosting", headers={"Host": f"127.0.0.1:{port}", "X-Forwarded-For": "192.168.1.55", "Connection": "close"})[0] == 401
        st_lan, hdr_lan, _ = _raw_http(
            port,
            "GET",
            "/api/v1/hosting",
            headers={
                "Host": f"127.0.0.1:{port}",
                "X-Forwarded-For": "192.168.1.55",
                "Authorization": f"Bearer {tok}",
                "Connection": "close",
            },
        )
        assert st_lan == 200
        assert hdr_lan.get("x-content-type-options") == "nosniff"

        # 6. Native unwrapped _Handler directly enforces 421 / 403 / PNA / nosniff
        native_srv = ThreadingHTTPServer(("127.0.0.1", 0), mgr._build_handler())
        native_port = int(native_srv.server_address[1])
        threading.Thread(target=native_srv.serve_forever, daemon=True).start()
        try:
            assert _raw_http(native_port, "GET", "/api/v1/health", headers={"Host": "evil.example:9999", "Connection": "close"})[0] == 421
            assert (
                _raw_http(
                    native_port,
                    "OPTIONS",
                    "/api/v1/health",
                    headers={
                        "Host": f"127.0.0.1:{native_port}",
                        "Origin": "https://evil.example",
                        "Access-Control-Request-Private-Network": "true",
                        "Connection": "close",
                    },
                )[0]
                == 403
            )
            st_n, hdr_n, _ = _raw_http(
                native_port, "GET", "/api/v1/health", headers={"Host": f"127.0.0.1:{native_port}", "Connection": "close"}
            )
            assert st_n == 200
            assert hdr_n.get("x-content-type-options") == "nosniff"
        finally:
            native_srv.shutdown()
            native_srv.server_close()
    finally:
        mgr.stop()


def test_gchat_oauth_callback_handler_http_security(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.parse
    from gchat_mcp import auth

    st = auth.AccountStore(state_dir=tmp_path / "state")
    cred_path = tmp_path / "client_secret.json"
    cred_path.write_text(
        json.dumps(
            {
                "installed": {
                    "client_id": "test-client-id",
                    "client_secret": "test-client-secret",
                    "token_uri": "https://oauth2.googleapis.com/token",
                }
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(auth, "resolve_browser_choice", lambda *_a, **_kw: {"id": "chrome", "name": "Google Chrome"})
    monkeypatch.setattr(auth, "_fetch_userinfo_email", lambda _tok: "oauth@example.com")

    class _FakeResp:
        def raise_for_status(self) -> None:
            return

        def json(self) -> dict[str, object]:
            return {"access_token": "tok-123", "expires_in": 3600}

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, *_a, **_kw):
            return _FakeResp()

    monkeypatch.setattr(auth.httpx, "Client", _FakeClient)

    def _drive_callback(auth_url: str, **_kw) -> None:
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(auth_url).query)
        redir = urllib.parse.urlsplit(qs["redirect_uri"][0])
        cb_port = int(redir.port or 0)
        state = qs["state"][0]

        def _probe() -> None:
            st_421, hdr_421, _ = _raw_http(cb_port, "GET", f"/callback?state={state}", headers={"Host": "evil.example:9999", "Connection": "close"})
            assert st_421 == 421
            assert hdr_421.get("x-content-type-options") == "nosniff"

            st_pna, hdr_pna, _ = _raw_http(
                cb_port,
                "OPTIONS",
                "/callback",
                headers={
                    "Host": f"127.0.0.1:{cb_port}",
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Private-Network": "true",
                    "Connection": "close",
                },
            )
            assert st_pna == 403
            assert hdr_pna.get("x-content-type-options") == "nosniff"

            st_400, hdr_400, _ = _raw_http(cb_port, "GET", "/callback?state=wrong", headers={"Host": f"127.0.0.1:{cb_port}", "Connection": "close"})
            assert st_400 == 400
            assert hdr_400.get("x-content-type-options") == "nosniff"

            # Google OAuth redirect cross-site top-level navigation must succeed
            st_200, hdr_200, _ = _raw_http(
                cb_port,
                "GET",
                f"/callback?code=auth-code-123&state={state}",
                headers={
                    "Host": f"127.0.0.1:{cb_port}",
                    "Sec-Fetch-Site": "cross-site",
                    "Sec-Fetch-Mode": "navigate",
                    "Connection": "close",
                },
            )
            assert st_200 == 200
            assert hdr_200.get("x-content-type-options") == "nosniff"

        threading.Thread(target=_probe, daemon=True).start()

    monkeypatch.setattr(auth, "open_url_in_browser", _drive_callback)
    res = auth.oauth_login_loopback(st, credentials_path=cred_path, alias="oauth-sec", timeout_seconds=15)
    assert res["account"]["email"] == "oauth@example.com"
