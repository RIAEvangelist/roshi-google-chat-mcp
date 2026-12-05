"""Comprehensive tests for Roshi's Google Chat MCP Local-Only / Intranet Hosting & Dashboard."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from gchat_mcp import cli, hosting, server


def _http_call(
    port: int,
    path: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str, dict[str, str]]:
    url = f"http://127.0.0.1:{port}{path}"
    req_headers = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=3.0) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace"), dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace"), dict(exc.headers.items())


def test_rfc1918_and_token_masking() -> None:
    assert hosting.is_rfc1918_ipv4("10.0.0.5") is True
    assert hosting.is_rfc1918_ipv4("172.16.10.2") is True
    assert hosting.is_rfc1918_ipv4("172.31.255.1") is True
    assert hosting.is_rfc1918_ipv4("192.168.1.42") is True
    assert hosting.is_rfc1918_ipv4("127.0.0.1") is False
    assert hosting.is_rfc1918_ipv4("169.254.1.10") is False
    assert hosting.is_rfc1918_ipv4("8.8.8.8") is False
    assert hosting.is_rfc1918_ipv4("172.32.0.1") is False
    assert hosting.is_rfc1918_ipv4("::1") is False

    tok = hosting.generate_bearer_token()
    assert tok.startswith("rsh_")
    masked = hosting.mask_token(tok)
    assert masked.startswith("rsh_...")
    assert masked.endswith(tok[-4:])
    assert tok not in masked
    assert hosting.mask_token("") == ""


def test_config_persistence_and_server_manager_sync(tmp_path: Path) -> None:
    mgr = hosting.HostingManager(
        state_dir=tmp_path,
        status_provider=lambda: {"accounts_count": 2, "privacy_locked": True, "redaction_enabled": True},
    )
    st0 = mgr.status()
    assert st0["mode"] == "local_only"
    assert st0["bind_host"] == "127.0.0.1"
    assert st0["port"] == 8788
    assert st0["canonical_url"] == "https://roshi.chat.local/"
    assert st0["require_auth"] is True
    assert st0["token_configured"] is False
    assert st0["token_preview"] == ""
    assert "bearer_token" not in st0

    reg_calls: list[dict[str, Any]] = []
    with mock.patch.object(hosting, "register_async", side_effect=lambda **kw: reg_calls.append(kw)):
        st1 = mgr.enable_intranet(require_auth=True)
        assert st1["mode"] == "intranet"
        assert st1["bind_host"] == "0.0.0.0"
        assert st1["token_configured"] is True
        assert st1["token_preview"].startswith("rsh_...")
        assert "bearer_token" not in st1

        # Raw token persisted privately on disk, never returned in status()
        raw_disk = json.loads((tmp_path / "hosting.json").read_text(encoding="utf-8"))
        raw_tok = raw_disk["bearer_token"]
        assert raw_tok.startswith("rsh_")
        assert raw_tok not in json.dumps(st1)
        assert reg_calls and reg_calls[-1]["expected_exposure"] == "intranet"
        assert reg_calls[-1]["local_hostname"] == "roshi.chat.local"

        st2 = mgr.rotate_token()
        raw_tok_2 = json.loads((tmp_path / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]
        assert raw_tok_2 != raw_tok
        assert raw_tok_2 not in json.dumps(st2)
        assert st2["token_preview"] == hosting.mask_token(raw_tok_2)

        st3 = mgr.disable_intranet()
        assert st3["mode"] == "local_only"
        assert st3["bind_host"] == "127.0.0.1"
        assert reg_calls[-1]["expected_exposure"] == "local_only"


def test_http_dashboard_api_and_bearer_auth_enforcement(tmp_path: Path) -> None:
    mgr = hosting.HostingManager(
        state_dir=tmp_path,
        status_provider=lambda: {
            "accounts_count": 3,
            "default_account": "work",
            "vault_spaces_count": 5,
            "vault_messages_count": 120,
            "privacy_locked": True,
            "redaction_enabled": True,
            "watch_rules_count": 1,
        },
    )
    with mock.patch.object(hosting, "register_async"):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            # 1. Health endpoint
            code, body, _ = _http_call(port, "/api/v1/health")
            assert code == 200
            health = json.loads(body)
            assert health["status"] == "ok"
            assert health["service"] == "roshi-google-chat-mcp"
            assert health["mode"] == "local_only"
            assert health["dashboard_url"] == "https://roshi.chat.local/"

            # 2. Dashboard HTML + Mokugyo asset
            code, html_body, _ = _http_call(port, "/")
            assert code == 200
            assert "Roshi&#x27;s Google Chat MCP" in html_body or "Roshi's Google Chat MCP" in html_body
            assert "https://roshi.chat.local/" in html_body
            assert "mokugyo.png" in html_body
            assert "Enable Intranet Access" in html_body

            code, _, _ = _http_call(port, "/assets/mokugyo.png")
            assert code == 200
            code, _, _ = _http_call(port, "/assets/../pyproject.toml")
            assert code == 404

            # 3. Non-loopback blocked with 403 in local_only mode
            code, body, _ = _http_call(port, "/api/v1/hosting", headers={"X-Forwarded-For": "192.168.1.55"})
            assert code == 403

            # 4. Loopback enables intranet via POST /api/v1/hosting
            code, body, _ = _http_call(
                port,
                "/api/v1/hosting",
                method="POST",
                payload={"action": "enable_intranet", "require_auth": True},
            )
            assert code == 200
            res = json.loads(body)
            assert res["hosting"]["mode"] == "intranet"
            assert res["hosting"]["token_configured"] is True

            # 5. Loopback can reveal token; raw token NEVER in GET /api/v1/hosting
            code, body, _ = _http_call(port, "/api/v1/hosting", method="POST", payload={"action": "reveal_token"})
            assert code == 200
            raw_token = json.loads(body)["bearer_token"]
            assert raw_token.startswith("rsh_")

            code, body, _ = _http_call(port, "/api/v1/hosting")
            assert code == 200
            assert raw_token not in body

            # 6. Non-loopback requires Bearer auth in intranet mode
            code, _, _ = _http_call(port, "/api/v1/hosting", headers={"X-Forwarded-For": "192.168.1.55"})
            assert code == 401
            code, _, _ = _http_call(
                port,
                "/api/v1/hosting",
                headers={"X-Forwarded-For": "192.168.1.55", "Authorization": "Bearer rsh_wrong"},
            )
            assert code == 401

            # 7. Valid Bearer token grants GET /api/v1/hosting over LAN, but reveal_token is ALWAYS 403!
            lan_headers = {"X-Forwarded-For": "192.168.1.55", "Authorization": f"Bearer {raw_token}"}
            code, body, _ = _http_call(port, "/api/v1/hosting", headers=lan_headers)
            assert code == 200
            lan_status = json.loads(body)
            assert lan_status["is_loopback_client"] is False
            assert raw_token not in body

            code, _, _ = _http_call(
                port,
                "/api/v1/hosting",
                method="POST",
                payload={"action": "reveal_token"},
                headers=lan_headers,
            )
            assert code == 403

            # 8. Dashboard HTML never leaks raw token
            code, html_intranet, _ = _http_call(port, "/", headers={"X-Forwarded-For": "192.168.1.55"})
            assert code == 200
            assert raw_token not in html_intranet

            # 9. Switch back to local_only via POST /api/v1/hosting
            code, body, _ = _http_call(
                port,
                "/api/v1/hosting",
                method="POST",
                payload={"mode": "local_only"},
            )
            assert code == 200
            assert json.loads(body)["hosting"]["mode"] == "local_only"
        finally:
            mgr.stop()


def test_mcp_tool_manage_hosting_and_cli_hosting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROSHI_GCHAT_STATE_DIR", str(tmp_path))
    mgr = hosting.get_hosting_manager()
    mgr.stop()

    with mock.patch.object(hosting, "register_async"):
        st = server.manage_hosting(action="status")
        assert st["mode"] == "local_only"
        assert st["canonical_url"] == "https://roshi.chat.local/"

        en = server.manage_hosting(action="enable_intranet", require_auth=True)
        assert en["mode"] == "intranet"
        assert en["token_configured"] is True
        raw_tok = json.loads((tmp_path / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]
        assert raw_tok not in json.dumps(en)

        rot = server.manage_hosting(action="rotate_token")
        raw_tok2 = json.loads((tmp_path / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]
        assert raw_tok2 != raw_tok
        assert raw_tok2 not in json.dumps(rot)

        started = server.manage_hosting(action="start", port=0)
        assert started["running"] is True
        stopped = server.manage_hosting(action="stop")
        assert stopped["running"] is False

        dis = server.manage_hosting(action="disable_intranet")
        assert dis["mode"] == "local_only"

        with pytest.raises(ValueError):
            server.manage_hosting(action="bogus")

        # CLI hosting subcommands
        def _run_cli(args: list[str]) -> dict[str, Any]:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(args)
            assert rc == 0
            return json.loads(buf.getvalue())

        c_status = _run_cli(["hosting", "status"])
        assert c_status["mode"] == "local_only"

        c_en = _run_cli(["hosting", "enable-intranet"])
        assert c_en["mode"] == "intranet"
        assert c_en["token_configured"] is True

        c_rot = _run_cli(["hosting", "rotate-token"])
        assert c_rot["token_preview"].startswith("rsh_...")

        c_dis = _run_cli(["hosting", "disable-intranet"])
        assert c_dis["mode"] == "local_only"

        c_stop = _run_cli(["hosting", "stop"])
        assert c_stop["running"] is False

        # Streamable HTTP helper invokes mcp.run(transport="streamable-http", ...)
        fake_mcp = mock.MagicMock()
        mgr.serve_mcp_http(fake_mcp, port=8898, start_dashboard=False)
        fake_mcp.run.assert_called_once_with(
            transport="streamable-http",
            host="127.0.0.1",
            port=8898,
            streamable_http_path="/mcp",
        )
