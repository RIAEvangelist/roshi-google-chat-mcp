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

from gchat_mcp import auth, cli, client as gchat_client, hosting, policy, server, vault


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


def _wait_for_job_done(port: int, job_id: str, timeout: float = 3.0) -> dict[str, Any]:
    import time

    deadline = time.time() + timeout
    while time.time() < deadline:
        code, body, _ = _http_call(port, "/api/v1/accounts")
        assert code == 200
        data = json.loads(body)
        job = data.get("active_job")
        if job and job.get("job_id") == job_id and job.get("status") in ("completed", "failed"):
            return data
        time.sleep(0.03)
    raise AssertionError(f"Background account job {job_id!r} did not finish within {timeout}s")


def test_accounts_api_crud_loopback_guard_and_zero_secret_leakage(tmp_path: Path) -> None:
    import re
    import time

    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)

    # Seed web + oauth accounts + webhook with real-looking secrets on disk
    web_prof = store.upsert_account(
        auth.AccountProfile(
            alias="personal",
            mode="web",
            email="roshi.personal@gmail.com",
            labels=["personal"],
            last_verified_at="2026-06-20T10:00:00Z",
        ),
        make_default=True,
    )
    Path(web_prof.profile_dir).mkdir(parents=True, exist_ok=True)
    store.save_cookies(
        web_prof,
        [
            {"name": "SAPISID", "value": "SUPER_SECRET_SAPISID_VALUE_999"},
            {"name": "SID", "value": "SUPER_SECRET_SID_VALUE_888"},
        ],
    )

    oauth_prof = store.upsert_account(
        auth.AccountProfile(
            alias="work",
            mode="oauth",
            email="roshi@sangha.org",
            last_verified_at="2026-06-20T09:00:00Z",
        )
    )
    store.save_token(
        oauth_prof,
        {
            "access_token": "ya29.SECRET_ACCESS_TOKEN_777",
            "refresh_token": "1//SECRET_REFRESH_TOKEN_666",
            "expires_at": int(time.time()) + 3600,
        },
    )
    store.add_webhook(
        "ops",
        "https://chat.googleapis.com/v1/spaces/S1/messages?key=SECRET_WH_KEY_555&token=SECRET_WH_TOK_444",
        "Ops notifications",
    )

    # Seed a vaulted message to confirm `remove` NEVER deletes local vault history
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)
    chat_vault.upsert_space("work", {"space_id": "spaces/S1", "display_name": "Ops"})
    chat_vault.upsert_message(
        "work",
        {
            "space_id": "spaces/S1",
            "space_name": "Ops",
            "message_id": "spaces/S1/messages/m1",
            "sender_name": "Roshi",
            "create_time": "2026-06-20T12:00:00Z",
            "create_time_ms": 1781956800000,
            "text": "Preserved vault record",
        },
    )

    mgr = hosting.HostingManager(state_dir=state_dir)
    with mock.patch.object(hosting, "register_async"):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            # 1. GET /api/v1/accounts returns safe metadata and ZERO secrets or raw 127.0.0.1 URLs
            code, body, _ = _http_call(port, "/api/v1/accounts")
            assert code == 200
            for forbidden in (
                "SUPER_SECRET_SAPISID_VALUE_999",
                "SUPER_SECRET_SID_VALUE_888",
                "ya29.SECRET_ACCESS_TOKEN_777",
                "1//SECRET_REFRESH_TOKEN_666",
                "SECRET_WH_KEY_555",
                "SECRET_WH_TOK_444",
            ):
                assert forbidden not in body
            assert not re.search(r"http://127\.0\.0\.1:\d+", body)

            data = json.loads(body)
            assert data["default_account"] == "personal"
            assert data["webhooks_count"] == 1
            assert data["active_job"] is None
            by_alias = {a["alias"]: a for a in data["accounts"]}
            assert set(by_alias.keys()) == {"personal", "work"}
            assert by_alias["personal"]["mode"] == "web"
            assert by_alias["personal"]["email"] == "roshi.personal@gmail.com"
            assert by_alias["personal"]["labels"] == ["personal"]
            assert by_alias["personal"]["is_default"] is True
            assert by_alias["personal"]["has_browser_profile"] is True
            assert by_alias["work"]["is_default"] is False
            assert by_alias["work"]["mode"] == "oauth"

            # 2. Dashboard HTML includes Multi-Account Manager UI & Zero-GCP modal with ZERO 127.0.0.1 URLs or secrets
            code, html_body, _ = _http_call(port, "/")
            assert code == 200
            for expected_fragment in (
                "Connected Google Chat Accounts",
                "+ Add Account",
                "Connect Google Chat Account",
                "Zero-GCP Web Session",
                "Silent Refresh",
                "Make Default",
                "+ Label",
                "mokugyo.png",
                "mokugyo-mallet.png",
                "/api/v1/accounts/connect",
                "/api/v1/accounts/refresh",
                "/api/v1/accounts/action",
            ):
                assert expected_fragment in html_body
            assert not re.search(r"http://127\.0\.0\.1:\d+", html_body)
            assert "SUPER_SECRET_SAPISID_VALUE_999" not in html_body
            assert "ya29.SECRET_ACCESS_TOKEN_777" not in html_body

            # 3. Non-loopback clients are strictly blocked (403) on ALL account mutation endpoints even in intranet mode
            code, _, _ = _http_call(port, "/api/v1/accounts", headers={"X-Forwarded-For": "192.168.1.99"})
            assert code == 403

            mgr.enable_intranet(require_auth=True, rebind=False, sync_server_manager=False)
            raw_tok = json.loads((state_dir / "hosting.json").read_text(encoding="utf-8"))["bearer_token"]

            # GET /api/v1/accounts requires Bearer token over LAN
            code, _, _ = _http_call(port, "/api/v1/accounts", headers={"X-Forwarded-For": "192.168.1.99"})
            assert code == 401
            lan_headers = {"X-Forwarded-For": "192.168.1.99", "Authorization": f"Bearer {raw_tok}"}
            code, lan_body, _ = _http_call(port, "/api/v1/accounts", headers=lan_headers)
            assert code == 200
            assert json.loads(lan_body)["is_loopback_client"] is False
            assert "SUPER_SECRET_SAPISID_VALUE_999" not in lan_body

            # POST /api/v1/accounts/* ALWAYS 403 for non-loopback even with valid Bearer token!
            for ep, pl in (
                ("/api/v1/accounts/connect", {"alias": "lan_hack", "mode": "web"}),
                ("/api/v1/accounts/refresh", {"account": "personal"}),
                ("/api/v1/accounts/action", {"action": "set_default", "account": "work"}),
            ):
                code, _, _ = _http_call(port, ep, method="POST", payload=pl, headers=lan_headers)
                assert code == 403

            # 4. Loopback POST /api/v1/accounts/action: set_default, add_label, remove_label, remove
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "add_label", "account": "work", "label": "Office"},
            )
            assert code == 200
            assert json.loads(body)["account"]["labels"] == ["Office"]

            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "set_default", "account": "Office"},
            )
            assert code == 200
            assert json.loads(body)["default_account"] == "work"

            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "remove_label", "account": "work", "label": "office"},
            )
            assert code == 200
            assert json.loads(body)["account"]["labels"] == []

            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "remove", "account": "work"},
            )
            assert code == 200
            rm_res = json.loads(body)
            assert rm_res["removed"] == "work"
            assert rm_res["default_account"] == "personal"
            # Vaulted messages MUST remain intact!
            assert chat_vault.stats()["messages"] == 1

            # Validation errors
            code, _, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "bogus", "account": "personal"},
            )
            assert code == 400
            code, _, _ = _http_call(
                port,
                "/api/v1/accounts/action",
                method="POST",
                payload={"action": "set_default", "account": "does_not_exist"},
            )
            assert code == 404
        finally:
            mgr.stop()


def test_accounts_background_connect_and_silent_refresh_lifecycle(tmp_path: Path) -> None:
    import time

    state_dir = tmp_path / "state"
    mgr = hosting.HostingManager(state_dir=state_dir)

    connect_calls: list[dict[str, Any]] = []
    refresh_calls: list[dict[str, Any]] = []

    def _fake_browser_login(
        store_arg: auth.AccountStore,
        *,
        alias: str | None = None,
        authuser: int = 0,
        headless: bool = False,
        timeout_seconds: int = 180,
        make_default: bool = False,
    ) -> dict[str, Any]:
        connect_calls.append(
            {
                "alias": alias,
                "authuser": authuser,
                "headless": headless,
                "make_default": make_default,
            }
        )
        prof = store_arg.upsert_account(
            auth.AccountProfile(
                alias=alias or "personal",
                mode="web",
                email="roshi.gmail@gmail.com",
                authuser=authuser,
                last_verified_at="2026-06-21T01:00:00Z",
            ),
            make_default=make_default,
        )
        Path(prof.profile_dir).mkdir(parents=True, exist_ok=True)
        store_arg.save_cookies(prof, [{"name": "SAPISID", "value": "SECRET_COOKIE_NEVER_EXPOSE"}])
        return {"status": "connected", "mode": "web", "account": prof.safe_dict()}

    def _fake_refresh_web(
        store_arg: auth.AccountStore,
        account: str | auth.AccountProfile | None = None,
        *,
        timeout_seconds: int = 45,
    ) -> dict[str, Any]:
        refresh_calls.append({"account": account, "timeout_seconds": timeout_seconds})
        prof = store_arg.get_account(account if isinstance(account, str) else None)
        prof.last_verified_at = "2026-06-21T02:30:00Z"
        prof = store_arg.upsert_account(prof, make_default=prof.is_default)
        return {"status": "refreshed", "mode": "web", "headless": True, "account": prof.safe_dict()}

    with (
        mock.patch.object(hosting, "register_async"),
        mock.patch.object(hosting, "browser_login_web_session", side_effect=_fake_browser_login),
        mock.patch.object(hosting, "refresh_web_session", side_effect=_fake_refresh_web),
    ):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            # 1. Start interactive zero-GCP web session connect with optional label
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/connect",
                method="POST",
                payload={
                    "alias": "personal",
                    "mode": "web",
                    "label": "home",
                    "authuser": 0,
                    "make_default": True,
                },
            )
            assert code == 200
            started = json.loads(body)
            assert started["status"] == "started"
            assert started["alias"] == "personal"
            job_id = started["job_id"]
            assert job_id.startswith("job_")

            final_data = _wait_for_job_done(port, job_id)
            assert final_data["active_job"]["status"] == "completed"
            assert final_data["active_job"]["kind"] == "connect"
            assert final_data["active_job"]["account"]["alias"] == "personal"
            assert final_data["active_job"]["account"]["labels"] == ["home"]
            assert final_data["default_account"] == "personal"
            assert "SECRET_COOKIE_NEVER_EXPOSE" not in json.dumps(final_data)
            assert connect_calls == [{"alias": "personal", "authuser": 0, "headless": False, "make_default": True}]

            # 2. Trigger silent headless refresh for web account
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/refresh",
                method="POST",
                payload={"account": "personal"},
            )
            assert code == 200
            ref_started = json.loads(body)
            assert ref_started["status"] == "started"
            ref_data = _wait_for_job_done(port, ref_started["job_id"])
            assert ref_data["active_job"]["status"] == "completed"
            assert ref_data["active_job"]["kind"] == "refresh"
            assert ref_data["active_job"]["account"]["last_verified_at"] == "2026-06-21T02:30:00Z"
            assert refresh_calls == [{"account": "personal", "timeout_seconds": 45}]

            # 3. Trigger OAuth verify/refresh and ensure raw Bearer token is NEVER leaked
            store = auth.AccountStore(state_dir=state_dir)
            oauth_prof = store.upsert_account(
                auth.AccountProfile(alias="workspace", mode="oauth", email="work@sangha.org")
            )
            store.save_token(
                oauth_prof,
                {"access_token": "ya29.NEVER_LEAK_OAUTH_TOKEN", "expires_at": int(time.time()) + 3600},
            )
            code, body, _ = _http_call(
                port,
                "/api/v1/accounts/refresh",
                method="POST",
                payload={"account": "workspace"},
            )
            assert code == 200
            oauth_ref = _wait_for_job_done(port, json.loads(body)["job_id"])
            assert oauth_ref["active_job"]["status"] == "completed"
            assert oauth_ref["active_job"]["account"]["last_verified_at"] != ""
            assert "ya29.NEVER_LEAK_OAUTH_TOKEN" not in json.dumps(oauth_ref)

            # 4. Unknown account refresh returns 404
            code, _, _ = _http_call(
                port,
                "/api/v1/accounts/refresh",
                method="POST",
                payload={"account": "nonexistent"},
            )
            assert code == 404
        finally:
            mgr.stop()


def test_silent_headless_refresh_helper_and_client_auto_retry(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)

    web_prof = store.upsert_account(
        auth.AccountProfile(alias="personal", mode="web", email="me@gmail.com", authuser=1),
        make_default=True,
    )
    oauth_prof = store.upsert_account(
        auth.AccountProfile(alias="work", mode="oauth", email="work@sangha.org")
    )

    # 1. refresh_web_session delegates to browser_login_web_session with headless=True
    with mock.patch.object(
        auth,
        "browser_login_web_session",
        return_value={"status": "refreshed", "mode": "web", "headless": True, "account": web_prof.safe_dict()},
    ) as mock_login:
        res = auth.refresh_web_session(store, "personal", timeout_seconds=45)
        assert res["status"] == "refreshed"
        assert res["headless"] is True
        mock_login.assert_called_once_with(
            store,
            alias="personal",
            authuser=1,
            headless=True,
            timeout_seconds=45,
            make_default=True,
        )

    # Non-web account rejected cleanly
    with pytest.raises(ValueError):
        auth.refresh_web_session(store, oauth_prof)

    # 2. GoogleChatClient detects expired web session -> silently refreshes ONCE -> retries cleanly
    client = gchat_client.GoogleChatClient(store=store, policy=pol, vault=chat_vault)
    attempts = {"count": 0}

    def _flaky_list_spaces_once(prof: auth.AccountProfile) -> list[dict[str, Any]]:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise gchat_client.WebSessionExpiredError("Redirected to accounts.google.com")
        return [{"space_id": "spaces/WEB1", "display_name": "Personal Chat", "space_type": "SPACE"}]

    with (
        mock.patch.object(client, "_web_list_spaces_once", side_effect=_flaky_list_spaces_once),
        mock.patch.object(
            gchat_client,
            "refresh_web_session",
            return_value={"status": "refreshed", "mode": "web", "account": web_prof.safe_dict()},
        ) as mock_refresh,
    ):
        listed = client.list_spaces(account="personal")
        assert listed["count"] == 1
        assert listed["spaces"][0]["space_id"] == "spaces/WEB1"
        assert attempts["count"] == 2
        mock_refresh.assert_called_once_with(store, web_prof, timeout_seconds=45)

    # 3. If silent headless refresh fails, raises PermissionError cleanly (never loops!)
    with (
        mock.patch.object(
            client,
            "_web_list_spaces_once",
            side_effect=gchat_client.WebSessionExpiredError("Missing SAPISID"),
        ),
        mock.patch.object(
            gchat_client,
            "refresh_web_session",
            side_effect=TimeoutError("Needs interactive 2FA"),
        ) as mock_refresh_fail,
    ):
        with pytest.raises(PermissionError, match="silent headless refresh failed"):
            client.list_spaces(account="personal")
        mock_refresh_fail.assert_called_once()

    # 4. _ensure_web_session_authenticated catches accounts.google.com redirect & missing SAPISID
    fake_page_redir = mock.MagicMock(url="https://accounts.google.com/v3/signin")
    fake_ctx_ok_cookies = mock.MagicMock()
    fake_ctx_ok_cookies.cookies.return_value = [{"name": "SAPISID", "value": "abc"}]
    with pytest.raises(gchat_client.WebSessionExpiredError):
        client._ensure_web_session_authenticated(fake_ctx_ok_cookies, fake_page_redir, web_prof)

    fake_page_chat = mock.MagicMock(url="https://chat.google.com/u/1/")
    fake_ctx_no_cookies = mock.MagicMock()
    fake_ctx_no_cookies.cookies.return_value = [{"name": "NID", "value": "123"}]
    with pytest.raises(gchat_client.WebSessionExpiredError):
        client._ensure_web_session_authenticated(fake_ctx_no_cookies, fake_page_chat, web_prof)

    # Valid URL + SAPISID cookie passes cleanly
    client._ensure_web_session_authenticated(fake_ctx_ok_cookies, fake_page_chat, web_prof)


def test_single_window_setup_route_and_auth_status(tmp_path: Path) -> None:
    mgr = hosting.HostingManager(state_dir=tmp_path)
    try:
        st = mgr.start(port=0, sync_server_manager=False)
        port = st["port"]

        # GET /setup renders single-window Account Access Setup with compact 3-row info strip,
        # system browser selector, and navigates back to `/` in the same window
        code, body, _ = _http_call(port, "/setup?reason=reauth&account=work")
        assert code == 200
        assert "Account Access Setup" in body
        assert "Re-authentication required" in body
        assert "work" in body
        assert 'id="setup-browser"' in body
        assert 'href="/"' in body
        assert "window.close(" not in body
        assert 'target="_blank"' not in body

        # GET /api/v1/auth/status reports crypto backend and on-demand reachability-gated mode
        code2, body2, _ = _http_call(port, "/api/v1/auth/status")
        assert code2 == 200
        data = json.loads(body2)
        assert data["setup_url"] == "https://roshi.chat.local/setup"
        assert data["heartbeat_mode"] == "on_demand_reachability_gated"
        assert "crypto_backend" in data
        assert "browsers" in data

        # POST /api/v1/setup/launch delegates cleanly on loopback
        with mock.patch(
            "gchat_mcp.hosting.open_dashboard_window",
            return_value={"status": "launched", "start_path": "/setup?reason=reauth&account=work"},
        ) as mock_open:
            code3, body3, _ = _http_call(
                port,
                "/api/v1/setup/launch",
                method="POST",
                payload={"reason": "reauth", "account": "work", "browser": "chrome"},
            )
            assert code3 == 200
            assert json.loads(body3)["status"] == "launched"
            mock_open.assert_called_once()
            assert mock_open.call_args.kwargs["start_path"] == "/setup?reason=reauth&account=work"
            assert mock_open.call_args.kwargs["browser"] == "chrome"
    finally:
        mgr.stop()


def test_system_browser_selection_and_persistence(tmp_path: Path) -> None:
    fake_chrome = tmp_path / "chrome.exe"
    fake_edge = tmp_path / "msedge.exe"
    fake_firefox = tmp_path / "firefox.exe"
    fake_chrome.write_text("", encoding="utf-8")
    fake_edge.write_text("", encoding="utf-8")
    fake_firefox.write_text("", encoding="utf-8")

    fake_browsers = [
        {
            "id": "chrome",
            "name": "Google Chrome",
            "executable_path": str(fake_chrome),
            "playwright_channel": "chrome",
            "is_chromium": True,
            "supports_web_session": True,
            "supports_oauth": True,
            "supports_app_window": True,
            "source": "known_path",
        },
        {
            "id": "msedge",
            "name": "Microsoft Edge",
            "executable_path": str(fake_edge),
            "playwright_channel": "msedge",
            "is_chromium": True,
            "supports_web_session": True,
            "supports_oauth": True,
            "supports_app_window": True,
            "source": "known_path",
        },
        {
            "id": "firefox",
            "name": "Mozilla Firefox",
            "executable_path": str(fake_firefox),
            "playwright_channel": None,
            "is_chromium": False,
            "supports_web_session": False,
            "supports_oauth": True,
            "supports_app_window": False,
            "source": "known_path",
        },
    ]

    with mock.patch.object(auth, "detect_installed_browsers", return_value=fake_browsers):
        # Default auto picks Chrome first
        resolved = auth.resolve_browser_choice(None, state_dir=tmp_path, require_chromium=True)
        assert resolved["id"] == "chrome"

        # Persisting preferred browser saves to auth_preferences.json and is respected
        saved = auth.set_preferred_browser("msedge", state_dir=tmp_path)
        assert saved["preferred_browser"] == "msedge"
        assert auth.get_preferred_browser(tmp_path) == "msedge"
        assert auth.resolve_browser_choice(None, state_dir=tmp_path)["id"] == "msedge"

        # Switching back to Chrome updates preference
        auth.set_preferred_browser("Google Chrome", state_dir=tmp_path)
        assert auth.get_preferred_browser(tmp_path) == "chrome"

        # Firefox works for OAuth (require_chromium=False) but raises helpful ValueError for Web Session
        assert auth.resolve_browser_choice("firefox", state_dir=tmp_path, require_chromium=False)["id"] == "firefox"
        with pytest.raises(ValueError, match="Workspace OAuth 2.0"):
            auth.resolve_browser_choice("firefox", state_dir=tmp_path, require_chromium=True)

        # open_url_in_browser launches the exact chosen executable
        with mock.patch.object(auth.subprocess, "Popen") as mock_popen:
            res = auth.open_url_in_browser("https://accounts.google.com/test", browser="chrome", state_dir=tmp_path)
            assert res["opened"] is True
            assert res["browser"]["id"] == "chrome"
            mock_popen.assert_called_once()
            assert mock_popen.call_args.args[0] == [str(fake_chrome), "https://accounts.google.com/test"]

        # HTTP API endpoints GET /api/v1/auth/browsers and POST /api/v1/auth/browser work end-to-end
        mgr = hosting.HostingManager(state_dir=tmp_path)
        try:
            st = mgr.start(port=0, sync_server_manager=False)
            port = st["port"]
            with mock.patch.object(hosting, "detect_installed_browsers", return_value=fake_browsers):
                code, body, _ = _http_call(port, "/api/v1/auth/browsers")
                assert code == 200
                bdata = json.loads(body)
                assert len(bdata["browsers"]) == 3
                assert bdata["preferred_browser"] == "chrome"

                code2, body2, _ = _http_call(
                    port,
                    "/api/v1/auth/browser",
                    method="POST",
                    payload={"browser": "msedge"},
                )
                assert code2 == 200
                assert json.loads(body2)["preferred_browser"] == "msedge"

                # Non-loopback POST /api/v1/auth/browser is rejected with 403
                code3, _, _ = _http_call(
                    port,
                    "/api/v1/auth/browser",
                    method="POST",
                    payload={"browser": "chrome"},
                    headers={"X-Forwarded-For": "192.168.1.50"},
                )
                assert code3 == 403

                # Incompatible browser on /api/v1/accounts/connect (firefox + web) returns 400 fast
                code4, body4, _ = _http_call(
                    port,
                    "/api/v1/accounts/connect",
                    method="POST",
                    payload={"alias": "personal", "mode": "web", "browser": "firefox"},
                )
                assert code4 == 400
                assert "Workspace OAuth 2.0" in json.loads(body4)["error"]

                # POST /api/v1/auth/oauth-client saves shared OAuth client privately without echoing secret
                code5, body5, _ = _http_call(
                    port,
                    "/api/v1/auth/oauth-client",
                    method="POST",
                    payload={
                        "client_id": "1234567890-abc.apps.googleusercontent.com",
                        "client_secret": "GOCSPX-TOP_SECRET_NEVER_ECHO",
                        "browser": "chrome",
                    },
                )
                assert code5 == 200
                odata = json.loads(body5)
                assert odata["status"] == "oauth_client_ready"
                assert "GOCSPX-TOP_SECRET_NEVER_ECHO" not in body5
                assert (tmp_path / "oauth_client.json").is_file()

                # Non-loopback POST /api/v1/auth/oauth-client is rejected with 403
                code6, _, _ = _http_call(
                    port,
                    "/api/v1/auth/oauth-client",
                    method="POST",
                    payload={"import_from_downloads": True},
                    headers={"X-Forwarded-For": "192.168.1.50"},
                )
                assert code6 == 403
        finally:
            mgr.stop()


def test_clean_chrome_launch_has_no_unsupported_flags(tmp_path: Path) -> None:
    """Ensure neither web login nor desktop_app passes unsupported Chromium flags."""
    store = auth.AccountStore(state_dir=tmp_path)
    captured_kwargs: dict[str, Any] = {}

    class _FakePage:
        url = "https://chat.google.com/u/0/"
        def goto(self, *_a: Any, **_kw: Any) -> None:
            pass
        def evaluate(self, *_a: Any, **_kw: Any) -> str:
            return "roshi@sangha.org"
        def wait_for_timeout(self, *_a: Any, **_kw: Any) -> None:
            pass

    class _FakeCtx:
        pages = [_FakePage()]
        def cookies(self, *_a: Any, **_kw: Any) -> list[dict[str, Any]]:
            return [{"name": "SAPISID", "value": "tok123", "domain": ".google.com", "path": "/"}]
        def close(self) -> None:
            pass

    class _FakeChromium:
        def launch_persistent_context(self, **kw: Any) -> _FakeCtx:
            captured_kwargs.update(kw)
            return _FakeCtx()

    class _FakePW:
        chromium = _FakeChromium()
        def __enter__(self) -> "_FakePW":
            return self
        def __exit__(self, *_a: Any) -> None:
            pass

    fake_chrome = tmp_path / "chrome.exe"
    fake_chrome.write_text("", encoding="utf-8")
    fake_browsers = [
        {
            "id": "chrome",
            "name": "Google Chrome",
            "executable_path": str(fake_chrome),
            "playwright_channel": "chrome",
            "is_chromium": True,
            "supports_web_session": True,
            "supports_oauth": True,
            "supports_app_window": True,
            "source": "known_path",
        }
    ]
    with (
        mock.patch.object(auth, "detect_installed_browsers", return_value=fake_browsers),
        mock.patch.object(auth, "detect_live_browser_cdp", return_value=None),
        mock.patch.object(auth, "_wake_live_browser_for_cdp", return_value=None),
        mock.patch("playwright.sync_api.sync_playwright", return_value=_FakePW()),
    ):
        res = auth.browser_login_web_session(store, alias="personal", browser="chrome")
        assert res["status"] == "connected"
        assert res["auth_source"] == "isolated_profile"
        assert "args" not in captured_kwargs
        assert "--enable-automation" in captured_kwargs.get("ignore_default_args", [])
        assert "--no-sandbox" in captured_kwargs.get("ignore_default_args", [])
        assert captured_kwargs.get("channel") == "chrome"


def test_live_chrome_cdp_attach_and_headless_cookie_hydration(tmp_path: Path) -> None:
    """Verify DevToolsActivePort discovery, live Chrome CDP attach, and client cookie hydration."""
    import socket

    # 1. Start a real loopback socket to verify detect_live_browser_cdp checks live reachability
    udir = tmp_path / "chrome_udir"
    udir.mkdir()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    live_port = srv.getsockname()[1]
    try:
        (udir / "DevToolsActivePort").write_text(
            f"{live_port}\n/devtools/browser/fake-guid-1234\n",
            encoding="utf-8",
        )
        with mock.patch.object(auth, "_browser_user_data_dirs", return_value=[udir]):
            info = auth.detect_live_browser_cdp("chrome")
            assert info is not None
            assert info["port"] == live_port
            assert info["ws_url"] == f"ws://127.0.0.1:{live_port}/devtools/browser/fake-guid-1234"
    finally:
        srv.close()

    # After socket closes, stale DevToolsActivePort is ignored cleanly
    with mock.patch.object(auth, "_browser_user_data_dirs", return_value=[udir]):
        assert auth.detect_live_browser_cdp("chrome") is None

    # 2. Live Chrome CDP attach opens a tab in contexts[0], captures cookies, closes tab & detaches cleanly
    store = auth.AccountStore(state_dir=tmp_path / "state")
    events: list[str] = []

    class _FakeTab:
        url = "https://chat.google.com/u/0/"
        def bring_to_front(self) -> None:
            events.append("bring_to_front")
        def goto(self, target: str, **_kw: Any) -> None:
            events.append(f"goto:{target}")
        def wait_for_timeout(self, _ms: int) -> None:
            pass
        def evaluate(self, _js: str) -> str:
            return "roshi@gmail.com"
        def close(self) -> None:
            events.append("tab_closed")

    class _FakeLiveCtx:
        def new_page(self) -> _FakeTab:
            events.append("new_page")
            return _FakeTab()
        def cookies(self, _urls: list[str]) -> list[dict[str, Any]]:
            return [
                {"name": "SAPISID", "value": "live_sapisid_secret", "domain": ".google.com", "path": "/", "secure": True}
            ]

    class _FakeCDPBrowser:
        contexts = [_FakeLiveCtx()]
        def close(self) -> None:
            events.append("cdp_detached")

    class _FakeChromiumCDP:
        def connect_over_cdp(self, ws_url: str, timeout: int = 0) -> _FakeCDPBrowser:
            events.append(f"connect:{ws_url}:{timeout}")
            return _FakeCDPBrowser()

    class _FakePWCDP:
        chromium = _FakeChromiumCDP()
        def __enter__(self) -> "_FakePWCDP":
            return self
        def __exit__(self, *_a: Any) -> None:
            pass

    fake_chrome = tmp_path / "chrome.exe"
    fake_chrome.write_text("", encoding="utf-8")
    fake_browsers = [
        {
            "id": "chrome",
            "name": "Google Chrome",
            "executable_path": str(fake_chrome),
            "playwright_channel": "chrome",
            "is_chromium": True,
            "supports_web_session": True,
            "supports_oauth": True,
            "supports_app_window": True,
            "live_attach_ready": True,
            "source": "known_path",
        }
    ]
    fake_cdp = {
        "browser_id": "chrome",
        "port": 9222,
        "ws_url": "ws://127.0.0.1:9222/devtools/browser/test-token",
        "source": "devtools_active_port",
    }
    with (
        mock.patch.object(auth, "detect_installed_browsers", return_value=fake_browsers),
        mock.patch.object(auth, "detect_live_browser_cdp", return_value=fake_cdp),
        mock.patch("playwright.sync_api.sync_playwright", return_value=_FakePWCDP()),
    ):
        res = auth.browser_login_web_session(store, alias="gmail_live", browser="chrome")
        assert res["status"] == "connected"
        assert res["auth_source"] == "live_browser_cdp"
        assert res["account"]["email"] == "roshi@gmail.com"
        assert "connect:ws://127.0.0.1:9222/devtools/browser/test-token:60000" in events
        assert "tab_closed" in events
        assert "cdp_detached" in events

    # 3. Client _open_web_context hydrates saved encrypted cookies into headless context
    pol = policy.PrivacyPolicy(path=tmp_path / "state" / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=tmp_path / "vault", policy=pol)
    client = gchat_client.GoogleChatClient(store=store, policy=pol, vault=chat_vault)
    prof = store.get_account("gmail_live")
    added_cookies: list[dict[str, Any]] = []

    class _FakeHeadlessCtx:
        def add_cookies(self, items: list[dict[str, Any]]) -> None:
            added_cookies.extend(items)

    fake_pw_client = mock.MagicMock()
    fake_pw_client.chromium.launch_persistent_context.return_value = _FakeHeadlessCtx()
    with mock.patch.object(gchat_client, "detect_system_browser_channel", return_value=("chrome", str(fake_chrome))):
        client._open_web_context(fake_pw_client, prof, headless=True)
    assert len(added_cookies) == 1
    assert added_cookies[0]["name"] == "SAPISID"
    assert added_cookies[0]["domain"] == ".google.com"

    # 4. open_remote_debugging_setup opens chrome://inspect/#remote-debugging when not yet enabled
    with (
        mock.patch.object(auth, "detect_installed_browsers", return_value=fake_browsers),
        mock.patch.object(auth, "detect_live_browser_cdp", return_value=None),
        mock.patch.object(auth, "_wake_live_browser_for_cdp", return_value=None),
        mock.patch.object(auth, "open_url_in_browser", return_value={"opened": True, "browser": fake_browsers[0]}) as mock_open_url,
    ):
        guide = auth.open_remote_debugging_setup("chrome", state_dir=tmp_path / "state")
        assert guide["status"] == "opened_setup_page"
        assert guide["inspect_url"] == "chrome://inspect/#remote-debugging"
        assert guide["opened_in_browser"] is True
        mock_open_url.assert_called_once()

        # browser_login_web_session with use_live_browser=True returns guided instructions & opens page
        res_guide = auth.browser_login_web_session(store, alias="personal", browser="chrome", use_live_browser=True)
        assert res_guide["status"] == "needs_remote_debugging_toggle"
        assert res_guide["inspect_url"] == "chrome://inspect/#remote-debugging"
        assert res_guide["opened_in_browser"] is True

        # HTTP endpoint POST /api/v1/auth/open-remote-debugging works on loopback and blocks non-loopback
        mgr = hosting.HostingManager(state_dir=tmp_path / "state")
        try:
            st = mgr.start(port=0, sync_server_manager=False)
            port = st["port"]
            c_ok, b_ok, _ = _http_call(
                port,
                "/api/v1/auth/open-remote-debugging",
                method="POST",
                payload={"browser": "chrome"},
            )
            assert c_ok == 200
            assert json.loads(b_ok)["inspect_url"] == "chrome://inspect/#remote-debugging"

            c_lan, _, _ = _http_call(
                port,
                "/api/v1/auth/open-remote-debugging",
                method="POST",
                payload={"browser": "chrome"},
                headers={"X-Forwarded-For": "192.168.1.99"},
            )
            assert c_lan == 403
        finally:
            mgr.stop()


def test_dashboard_chat_explorer_spaces_messages_search_sync_and_send(tmp_path: Path) -> None:
    """Verify Sanctuary Chat Explorer UI, vaulted spaces/messages/search APIs, sync job, send, and privacy/loopback guards."""
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    store.upsert_account(
        auth.AccountProfile(alias="personal", mode="web", email="roshi@gmail.com"),
        make_default=True,
    )
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    pol.add_redaction_term("SECRET-9876", replacement="[REDACTED-CODE]")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)
    chat_vault.upsert_space(
        "personal",
        {
            "space_id": "spaces/DM_ALICE",
            "display_name": "Alice Zen",
            "space_type": "DIRECT_MESSAGE",
            "account_email": "roshi@gmail.com",
        },
        account_email="roshi@gmail.com",
    )
    chat_vault.upsert_message(
        "personal",
        {
            "space_id": "spaces/DM_ALICE",
            "space_name": "Alice Zen",
            "message_id": "msg_1",
            "thread_id": "spaces/DM_ALICE/threads/t1",
            "sender_name": "Alice",
            "text": "Tea ceremony starts at 5pm with code SECRET-9876",
            "create_time": "2026-12-05T17:00:00Z",
            "create_time_ms": 1796490000000,
        },
        account_email="roshi@gmail.com",
    )

    mgr = hosting.HostingManager(state_dir=state_dir, vault_dir=vault_dir)
    try:
        st = mgr.start(port=0, sync_server_manager=False)
        port = st["port"]

        # 1. Dashboard HTML includes Sanctuary Chat Explorer and zero raw loopback URLs
        import re
        code_html, html_body, _ = _http_call(port, "/")
        assert code_html == 200
        assert 'id="chat-explorer-section"' in html_body
        assert "/api/v1/spaces" in html_body
        assert "/api/v1/messages" in html_body
        assert "/api/v1/search" in html_body
        assert "/api/v1/sync" in html_body
        assert "/api/v1/messages/send" in html_body
        assert not re.search(r"https?://(?:127\.0\.0\.1|localhost):\d+", html_body)

        # 2. GET /api/v1/spaces returns vaulted space & stats
        code_sp, body_sp, _ = _http_call(port, "/api/v1/spaces?account=personal")
        assert code_sp == 200
        sp_data = json.loads(body_sp)
        assert sp_data["count"] == 1
        assert sp_data["spaces"][0]["space_id"] == "spaces/DM_ALICE"
        assert sp_data["vault_stats"]["messages"] == 1

        # 3. GET /api/v1/messages returns redacted message body
        code_m, body_m, _ = _http_call(port, "/api/v1/messages?space=spaces/DM_ALICE&account=personal")
        assert code_m == 200
        m_data = json.loads(body_m)
        assert m_data["count"] == 1
        assert "[REDACTED-CODE]" in m_data["messages"][0]["text"]
        assert "SECRET-9876" not in body_m

        # 4. GET /api/v1/search matches clean text and enforces anti-oracle on redacted term
        code_q, body_q, _ = _http_call(port, "/api/v1/search?q=ceremony")
        assert code_q == 200
        q_data = json.loads(body_q)
        assert q_data["count"] == 1
        assert "SECRET-9876" not in body_q

        code_red, body_red, _ = _http_call(port, "/api/v1/search?q=SECRET-9876")
        assert code_red == 200
        assert json.loads(body_red)["count"] == 0

        # 5. POST /api/v1/messages/send supports dry-run preview & live send (mocked), blocks non-loopback
        code_prev, body_prev, _ = _http_call(
            port,
            "/api/v1/messages/send",
            method="POST",
            payload={"space": "spaces/DM_ALICE", "account": "personal", "text": "On my way!", "dry_run": True},
        )
        assert code_prev == 200
        prev_data = json.loads(body_prev)
        assert prev_data["dry_run"] is True
        assert prev_data["payload"]["text"] == "On my way!"

        with mock.patch.object(
            gchat_client.GoogleChatClient,
            "send_message",
            return_value={"status": "sent", "mode": "web", "account": "personal", "space_id": "spaces/DM_ALICE", "text": "Hello!"},
        ) as mock_send:
            code_send, body_send, _ = _http_call(
                port,
                "/api/v1/messages/send",
                method="POST",
                payload={"space": "spaces/DM_ALICE", "account": "personal", "text": "Hello!", "dry_run": False},
            )
            assert code_send == 200
            assert json.loads(body_send)["status"] == "sent"
            mock_send.assert_called_once()

        code_send_lan, _, _ = _http_call(
            port,
            "/api/v1/messages/send",
            method="POST",
            payload={"space": "spaces/DM_ALICE", "text": "Blocked"},
            headers={"X-Forwarded-For": "192.168.1.50"},
        )
        assert code_send_lan == 403

        # 6. POST /api/v1/sync runs background sync, surfaces reauth_accounts, and blocks non-loopback
        with mock.patch.object(
            gchat_client.GoogleChatClient,
            "sync_all_spaces",
            return_value={
                "results": [
                    {"account": "personal", "space_id": "spaces/DM_ALICE", "added": 2},
                    {"account": "work", "error": "Web session expired (reauth required)"},
                ],
                "vault_stats": {"spaces": 1, "messages": 3},
            },
        ):
            code_sy, body_sy, _ = _http_call(
                port,
                "/api/v1/sync",
                method="POST",
                payload={"all_accounts": True},
            )
            assert code_sy == 200
            assert json.loads(body_sy)["status"] == "started"

            # Wait briefly for background sync thread to complete
            done_job = None
            for _ in range(30):
                _, body_st, _ = _http_call(port, "/api/v1/sync/status")
                j = json.loads(body_st).get("sync_job")
                if j and j.get("status") == "completed":
                    done_job = j
                    break
                time.sleep(0.05)
            assert done_job is not None
            assert done_job["synced_spaces"] == 1
            assert done_job["added_messages"] == 2
            assert done_job["reauth_accounts"] == ["work"]

        code_sy_lan, _, _ = _http_call(
            port,
            "/api/v1/sync",
            method="POST",
            payload={"all_accounts": True},
            headers={"X-Forwarded-For": "192.168.1.50"},
        )
        assert code_sy_lan == 403
    finally:
        mgr.stop()


def test_web_cookie_sanitization_and_hydration_guard(tmp_path: Path) -> None:
    """Host-only cookies use url (not domain), dot cookies use domain+path, and stale cookies.json never overwrites rotated profile cookies."""
    sanitized = gchat_client.GoogleChatClient._sanitize_playwright_cookies(
        [
            {"name": "SAPISID", "value": "v1", "domain": ".google.com", "path": "/", "secure": True},
            {"name": "OSID", "value": "v2", "domain": "chat.google.com", "path": "/", "secure": True},
        ]
    )
    assert len(sanitized) == 2
    assert sanitized[0]["domain"] == ".google.com"
    assert "url" not in sanitized[0]
    assert sanitized[1]["url"] == "https://chat.google.com/"
    assert "domain" not in sanitized[1]

    # Verify hydration guard skips re-injecting older cookies.json once profile already has SAPISID
    store = auth.AccountStore(state_dir=tmp_path / "state")
    prof = store.upsert_account(
        auth.AccountProfile(alias="acct1", mode="web", email="a@gmail.com"),
        make_default=True,
    )
    store.save_cookies(prof, [{"name": "SAPISID", "value": "old", "domain": ".google.com", "path": "/"}])
    pol = policy.PrivacyPolicy(path=tmp_path / "state" / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=tmp_path / "vault", policy=pol)
    cli = gchat_client.GoogleChatClient(store=store, policy=pol, vault=chat_vault)

    calls: list[int] = []

    class _Ctx:
        def __init__(self, has_sapisid: bool) -> None:
            self._has = has_sapisid
        def cookies(self, _urls: list[str]) -> list[dict[str, Any]]:
            return [{"name": "SAPISID", "value": "rotated"}] if self._has else []
        def add_cookies(self, items: list[dict[str, Any]]) -> None:
            calls.append(len(items))

    fake_pw = mock.MagicMock()
    with mock.patch.object(gchat_client, "detect_system_browser_channel", return_value=("chrome", "")):
        # First open: profile empty -> hydrates cookies and writes marker
        fake_pw.chromium.launch_persistent_context.return_value = _Ctx(has_sapisid=False)
        cli._open_web_context(fake_pw, prof, headless=True)
        assert len(calls) == 1

        # Second open: profile already has rotated SAPISID & cookies.json wasn't updated -> does NOT overwrite!
        fake_pw.chromium.launch_persistent_context.return_value = _Ctx(has_sapisid=True)
        cli._open_web_context(fake_pw, prof, headless=True)
        assert len(calls) == 1

