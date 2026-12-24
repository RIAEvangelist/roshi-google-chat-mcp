"""Unit tests for TWiN's Bridge + Persistent Live CDP runtime routing, sidebar fallback, and structured errors."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from gchat_mcp import auth, hosting, policy, server, twin_bridge_client, vault  # noqa: E402
from gchat_mcp.browser_bridge import LiveBrowserUnavailableError, PersistentCDPBridge  # noqa: E402
from gchat_mcp.client import GoogleChatClient, WebSessionExpiredError  # noqa: E402


def _http_json(port: int, path: str, *, method: str = "GET", payload: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_twin_bridge_locator_last_and_ping(tmp_path: Path) -> None:
    client = twin_bridge_client.TwinBridgeClient(mcp_id="test", session_id="s1")
    with mock.patch.object(client, "dispatch", side_effect=RuntimeError("timed out")):
        assert client.ping(timeout=0.5) is False
    with mock.patch.object(client, "dispatch", return_value={"ok": True}):
        assert client.ping(timeout=0.5) is True

    page = twin_bridge_client.TwinBridgePage(client, 42, initial_url="https://chat.google.com/u/0/")
    last_loc = page.locator('div[role="textbox"][contenteditable="true"]').last
    calls: list[tuple[str, dict[str, Any]]] = []

    def _fake_dispatch(action: str, params: dict[str, Any] | None = None, **_: Any) -> Any:
        calls.append((action, dict(params or {})))
        if action == "scripting.action" and (params or {}).get("action") == "query_selectors":
            return {"result": {"count": 3, "visible": True, "enabled": True}}
        return {"result": {"ok": True}}

    with mock.patch.object(client, "dispatch", side_effect=_fake_dispatch):
        last_loc.fill("Hello TWiN")
    fill_calls = [p for a, p in calls if a == "scripting.action" and p.get("action") == "dom_fill"]
    assert len(fill_calls) == 1
    assert fill_calls[0]["args"]["index"] == 2
    assert fill_calls[0]["args"]["value"] == "Hello TWiN"


def test_persistent_bridge_prefers_twin_bridge_when_ping_ok(tmp_path: Path) -> None:
    bridge = PersistentCDPBridge(state_dir=tmp_path)
    fake_page = mock.MagicMock()
    fake_page.is_closed.return_value = False
    fake_ctx = mock.MagicMock()

    with (
        mock.patch.object(twin_bridge_client, "ensure_twin_bridge_session", return_value={"session_id": "s1", "browser": "chrome", "profile_directory": "Default"}),
        mock.patch.object(twin_bridge_client.TwinBridgeClient, "ping", return_value=True),
        mock.patch.object(twin_bridge_client.TwinBridgeClient, "open_context_and_page", return_value=(fake_ctx, fake_page, False)),
        mock.patch("gchat_mcp.browser_bridge.set_agent_control_indicator") as mock_ind,
    ):
        res = bridge.run_on_live_tab(
            "chrome",
            lambda _ctx, _pg, transport: {"transport": transport},
            target_url="https://chat.google.com/u/0/",
            status_text="Listing spaces…",
        )
        assert res == {"transport": "twin_bridge"}
        assert mock_ind.call_count >= 2
    bridge.close()


def test_persistent_bridge_falls_back_to_live_cdp_when_twin_ping_times_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bridge = PersistentCDPBridge(state_dir=tmp_path)
    fake_page = mock.MagicMock()
    fake_page.is_closed.return_value = False
    fake_page.url = "https://chat.google.com/u/0/"
    fake_ctx = mock.MagicMock()
    fake_ctx.pages = [fake_page]
    fake_browser = mock.MagicMock()
    fake_browser.is_connected.return_value = True
    fake_browser.contexts = [fake_ctx]
    fake_pw = mock.MagicMock()
    fake_pw.chromium.connect_over_cdp.return_value = fake_browser

    with (
        mock.patch.object(twin_bridge_client, "ensure_twin_bridge_session", return_value={"session_id": "s1", "browser": "chrome"}),
        mock.patch.object(twin_bridge_client.TwinBridgeClient, "ping", return_value=False),
        mock.patch.object(bridge, "_start_playwright_clean", return_value=fake_pw),
        mock.patch("gchat_mcp.browser_bridge.detect_live_browser_cdp", return_value={"port": 9222, "ws_url": "ws://127.0.0.1:9222/devtools/browser/abc"}),
        mock.patch("gchat_mcp.browser_bridge.bring_browser_window_to_front"),
        mock.patch("gchat_mcp.browser_bridge.set_agent_control_indicator"),
        mock.patch("gchat_mcp.browser_bridge.clear_agent_control_indicator"),
    ):
        # By default, when TWiN's Bridge is installed/connected, NEVER silently fall back to CDP prompt
        monkeypatch.delenv("ROSHI_ALLOW_CDP_FALLBACK", raising=False)
        with pytest.raises(twin_bridge_client.TwinBridgeInstalledButUnavailableError):
            bridge.run_on_live_tab(
                "chrome",
                lambda _ctx, _pg, transport: {"transport": transport},
                target_url="https://chat.google.com/u/0/",
                profile_directory="Default",
                account_hint="jane@example.com",
            )
        fake_pw.chromium.connect_over_cdp.assert_not_called()

        # When ROSHI_ALLOW_CDP_FALLBACK=1 is explicitly enabled, fall back cleanly to live CDP
        monkeypatch.setenv("ROSHI_ALLOW_CDP_FALLBACK", "1")
        res = bridge.run_on_live_tab(
            "chrome",
            lambda _ctx, _pg, transport: {"transport": transport},
            target_url="https://chat.google.com/u/0/",
            profile_directory="Default",
            account_hint="jane@example.com",
        )
        assert res == {"transport": "live_browser_cdp"}
        fake_pw.chromium.connect_over_cdp.assert_called_once()
    bridge.close()


def test_persistent_bridge_403_opens_remote_debugging_and_raises_permission_error(tmp_path: Path) -> None:
    bridge = PersistentCDPBridge(state_dir=tmp_path)
    fake_pw = mock.MagicMock()
    fake_pw.chromium.connect_over_cdp.side_effect = RuntimeError("WebSocket error: 403 Forbidden")

    with (
        mock.patch.object(twin_bridge_client, "ensure_twin_bridge_session", return_value=None),
        mock.patch.object(bridge, "_start_playwright_clean", return_value=fake_pw),
        mock.patch("gchat_mcp.browser_bridge.detect_live_browser_cdp", return_value={"port": 9222, "ws_url": "ws://127.0.0.1:9222/devtools/browser/abc"}),
        mock.patch("gchat_mcp.browser_bridge.bring_browser_window_to_front"),
        mock.patch(
            "gchat_mcp.browser_bridge.open_remote_debugging_setup",
            return_value={"browser": "chrome", "browser_name": "Google Chrome", "inspect_url": "chrome://inspect/#remote-debugging"},
        ) as mock_setup,
    ):
        with pytest.raises(PermissionError, match="403"):
            bridge.run_on_live_tab("chrome", lambda _c, _p, _t: None)
        mock_setup.assert_called_once_with("chrome", state_dir=tmp_path, force_open=True)
    bridge.close()


def test_web_send_message_resolves_space_name_from_live_sidebar_without_headless(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)

    prof = store.upsert_account(
        auth.AccountProfile(
            alias="flashevangelist_gmail.com",
            mode="web",
            email="flashevangelist@gmail.com",
            extra={"auth_source": "live_browser_cdp", "browser": "chrome"},
        ),
        make_default=True,
    )

    fake_page = mock.MagicMock()
    fake_page.url = "https://chat.google.com/u/0/app/chat/TWIN123"
    fake_box = mock.MagicMock()
    fake_page.locator.return_value.last = fake_box
    fake_group_loc = mock.MagicMock()
    fake_group_loc.count.return_value = 1
    fake_group_loc.is_visible.return_value = True
    fake_page.locator.return_value.first = fake_group_loc
    send_state = {"cleared": False}

    def _fake_eval(script: Any, arg: Any = None) -> Any:
        s = str(script)
        if "maxTail" in s:
            if send_state["cleared"]:
                return {
                    "checked": True,
                    "wrong_space": False,
                    "alert_error": False,
                    "total_count": 1,
                    "messages": [{"id": "srv_msg_twin_1", "text": "Slide deck", "has_error": False, "has_retry": False, "pending": False}],
                }
            return {"checked": True, "wrong_space": False, "alert_error": False, "total_count": 0, "messages": []}
        if "location.href" in s and "DataTransfer" not in s:
            return "https://chat.google.com/u/0/app/chat/TWIN123"
        if isinstance(arg, dict) and "text" in arg:
            return {"ok": True, "len": len(arg["text"])}
        if "Send message" in s:
            send_state["cleared"] = True
            return {"found": True, "clicked": True, "wasDisabled": False}
        return {"found": True, "cleared": True, "len": 0}

    fake_page.evaluate.side_effect = _fake_eval

    fake_ctx = mock.MagicMock()
    fake_ctx.cookies.return_value = [{"name": "SAPISID", "value": "live-sapisid", "domain": ".google.com", "path": "/"}]

    mock_bridge = mock.MagicMock()
    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, fake_page, "live_browser_cdp")

    client = GoogleChatClient(
        store=store,
        policy=pol,
        vault=chat_vault,
        cdp_bridge=mock_bridge,
        allow_daemon_proxy=False,
    )

    live_spaces = [
        {
            "space_id": "spaces/TWIN123",
            "web_group_id": "space/TWIN123",
            "display_name": "TWiN",
            "space_type": "SPACE",
        }
    ]
    with mock.patch.object(client, "_extract_web_spaces", return_value=live_spaces):
        # Empty vault -> send_message(dry_run=True) resolves "TWiN" via live list_spaces
        prev = client.send_message(space="TWiN", text="Slide deck", account=prof.alias, dry_run=True)
        assert prev["dry_run"] is True
        assert prev["space_id"] == "spaces/TWIN123"
        assert prev["space_name"] == "TWiN"

        # Clear vault to verify _web_send_message_once's own live sidebar fallback!
        with chat_vault._connect() as conn:
            conn.execute("DELETE FROM spaces")
            conn.commit()
        sent = client._web_send_message_once(prof, "TWiN", "Slide deck")
        assert sent["status"] == "sent_via_web"
        assert sent["space_id"] == "spaces/TWIN123"
        assert sent["send_method"] == "clipboard_paste"
        assert sent["compose_cleared"] is True


def test_live_browser_session_expired_does_not_loop_45s_headless(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)
    store.upsert_account(
        auth.AccountProfile(
            alias="flashevangelist_gmail.com",
            mode="web",
            email="flashevangelist@gmail.com",
            extra={"auth_source": "live_browser_cdp", "browser": "chrome"},
        ),
        make_default=True,
    )
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)

    with (
        mock.patch.object(
            client,
            "_web_list_spaces_once",
            side_effect=WebSessionExpiredError("Signed out in Chrome", from_live_browser=True),
        ),
        mock.patch("gchat_mcp.client.refresh_web_session") as mock_refresh,
    ):
        with pytest.raises(PermissionError, match="Signed out in Chrome"):
            client.list_spaces(account="flashevangelist_gmail.com")
        mock_refresh.assert_not_called()


def test_server_tools_return_structured_error_json(tmp_path: Path) -> None:
    with (
        mock.patch.object(server.vault, "list_spaces", return_value=[]),
        mock.patch.object(
            server.client,
            "list_spaces",
            side_effect=PermissionError("Remote debugging is not active"),
        ),
    ):
        res_list = server.list_spaces(account="flashevangelist_gmail.com", source="live")
        assert res_list["status"] == "error"
        assert res_list["error_type"] == "PermissionError"
        assert "Remote debugging" in res_list["error"]
        assert res_list["action_required"] == "reauth_or_enable_remote_debugging"
        assert res_list["spaces"] == []

    with mock.patch.object(
        server.client,
        "send_message",
        side_effect=PermissionError("Remote debugging is not active"),
    ):
        res_send = server.send_message(space="TWiN", text="hi", account="flashevangelist_gmail.com", dry_run=False)
        assert res_send["status"] == "error"
        assert res_send["error_type"] == "PermissionError"
        assert res_send["dry_run"] is False
        assert res_send["space"] == "TWiN"


def test_hosting_bridge_endpoints_and_loopback_guard(tmp_path: Path) -> None:
    mgr = hosting.HostingManager(state_dir=tmp_path)
    try:
        st = mgr.start(port=0, sync_server_manager=False)
        port = st["port"]

        code_st, body_st = _http_json(port, "/api/v1/bridge/status")
        assert code_st == 200
        assert body_st["status"] == "ok"
        assert "connected" in body_st["bridge"]

        # Non-loopback rejected with 403
        code_lan, _ = _http_json(
            port,
            "/api/v1/bridge/execute",
            method="POST",
            payload={"op": "list_spaces"},
            headers={"X-Forwarded-For": "192.168.1.99"},
        )
        assert code_lan == 403

        with mock.patch.object(mgr._cdp_bridge, "run_on_live_tab") as _:
            with mock.patch("gchat_mcp.client.GoogleChatClient.list_spaces", return_value={"count": 1, "spaces": [{"space_id": "spaces/T1", "display_name": "TWiN"}]}):
                code_ex, body_ex = _http_json(
                    port,
                    "/api/v1/bridge/execute",
                    method="POST",
                    payload={"op": "list_spaces", "account": "flashevangelist_gmail.com"},
                )
                assert code_ex == 200
                assert body_ex["result"]["count"] == 1
    finally:
        mgr.stop()


def test_twin_bridge_open_context_skips_wedged_loading_tab_and_opens_fresh_when_all_blocked() -> None:
    client = twin_bridge_client.TwinBridgeClient(mcp_id="test", session_id="s1")

    # Case 1: First matching tab is wedged in status="loading"; second tab is healthy "complete" -> pick second!
    def _dispatch_pick_healthy(action: str, params: dict[str, Any] | None = None, **_: Any) -> Any:
        if action == "tabs.list":
            return {
                "tabs": [
                    {"id": 101, "url": "https://chat.google.com/app/chat/STUCK", "status": "loading", "active": False},
                    {"id": 102, "url": "https://chat.google.com/app/chat/GOOD", "status": "complete", "active": True},
                ]
            }
        if action == "scripting.action" and (params or {}).get("tabId") == 102:
            return {"result": {"url": "https://chat.google.com/app/chat/GOOD", "readyState": "complete"}}
        if action == "indicator.set":
            return {"ok": True}
        raise AssertionError(f"Unexpected dispatch: {action} {params}")

    with mock.patch.object(client, "dispatch", side_effect=_dispatch_pick_healthy):
        _ctx, page, opened_new = client.open_context_and_page(
            "https://chat.google.com/u/0/",
            match_prefixes=["https://chat.google.com/"],
            activate=False,
        )
        assert page.tab_id == 102
        assert opened_new is False

    # Case 2: Every matching tab is wedged/unresponsive (e.g., beforeunload modal) -> force_new opens tab 205!
    ensure_calls: list[dict[str, Any]] = []

    def _dispatch_all_wedged(action: str, params: dict[str, Any] | None = None, **_: Any) -> Any:
        if action == "tabs.list":
            return {
                "tabs": [
                    {"id": 101, "url": "https://chat.google.com/app/chat/STUCK1", "status": "loading", "active": False},
                    {"id": 102, "url": "https://chat.google.com/app/chat/STUCK2", "status": "complete", "active": True},
                ]
            }
        if action == "scripting.action":
            raise RuntimeError("TWiN's Bridge timed out waiting for 'scripting.action' after 3.5s.")
        if action == "tabs.ensure":
            ensure_calls.append(dict(params or {}))
            return {"tab": {"id": 205, "url": "https://chat.google.com/u/0/", "status": "complete"}, "opened_new": True}
        raise AssertionError(f"Unexpected dispatch: {action} {params}")

    with mock.patch.object(client, "dispatch", side_effect=_dispatch_all_wedged):
        _ctx, page, opened_new = client.open_context_and_page(
            "https://chat.google.com/u/0/",
            match_prefixes=["https://chat.google.com/"],
            activate=False,
        )
        assert page.tab_id == 205
        assert opened_new is True
        assert len(ensure_calls) == 1
        assert ensure_calls[0]["force_new"] is True
        assert ensure_calls[0]["match_prefixes"] == ["__never_reuse__"]
        assert set(ensure_calls[0]["exclude_tab_ids"]) == {101, 102}


def test_persistent_bridge_recovers_from_wedged_tab_without_cdp_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ROSHI_ALLOW_CDP_FALLBACK", raising=False)
    bridge = PersistentCDPBridge(state_dir=tmp_path)

    wedged_page = mock.MagicMock()
    wedged_page.tab_id = 101
    wedged_page.is_closed.return_value = False
    wedged_page.is_responsive.return_value = True

    fresh_page = mock.MagicMock()
    fresh_page.tab_id = 202
    fresh_page.is_closed.return_value = False
    fresh_page.is_responsive.return_value = True

    fake_ctx = mock.MagicMock()
    open_calls: list[dict[str, Any]] = []

    def _fake_open(_url: str, **kwargs: Any) -> tuple[Any, Any, bool]:
        open_calls.append(dict(kwargs))
        if kwargs.get("force_new"):
            return fake_ctx, fresh_page, True
        return fake_ctx, wedged_page, False

    seen_tabs: list[int] = []

    def _cb(_ctx: Any, pg: Any, transport: str) -> dict[str, Any]:
        seen_tabs.append(pg.tab_id)
        if pg.tab_id == 101:
            raise RuntimeError("TWiN's Bridge timed out waiting for 'cdp.evaluate' after 45s.")
        return {"ok": True, "tab_id": pg.tab_id, "transport": transport}

    with (
        mock.patch.object(twin_bridge_client, "ensure_twin_bridge_session", return_value={"session_id": "s1", "browser": "chrome", "profile_directory": "Profile 12"}),
        mock.patch.object(twin_bridge_client.TwinBridgeClient, "ping", return_value=True),
        mock.patch.object(twin_bridge_client.TwinBridgeClient, "open_context_and_page", side_effect=_fake_open),
        mock.patch.object(bridge, "_start_playwright_clean") as mock_pw,
        mock.patch("gchat_mcp.browser_bridge.set_agent_control_indicator"),
    ):
        res = bridge.run_on_live_tab(
            "chrome",
            _cb,
            target_url="https://chat.google.com/u/0/",
            profile_directory="Profile 12",
            account_hint="kit@example.com",
            allow_fresh_tab_retry=True,
        )
        assert res == {"ok": True, "tab_id": 202, "transport": "twin_bridge"}
        assert seen_tabs == [101, 202]
        assert len(open_calls) == 2
        assert open_calls[1].get("force_new") is True
        assert 101 in (open_calls[1].get("exclude_tab_ids") or set())
        wedged_page.close.assert_called_once()
        fresh_page.close.assert_not_called()
        # Must NEVER fall back to Playwright connect_over_cdp ("Allow remote debugging?" dialog)!
        mock_pw.assert_not_called()
    bridge.close()


def test_persistent_bridge_closes_failed_retry_and_unresponsive_cached_tabs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ROSHI_ALLOW_CDP_FALLBACK", raising=False)
    bridge = PersistentCDPBridge(state_dir=tmp_path)

    # Part A: Retry tab ALSO raises wedged error -> both old (101) and newly-opened retry tab (202) are closed!
    wedged_page = mock.MagicMock()
    wedged_page.tab_id = 101
    wedged_page.is_closed.return_value = False
    failed_fresh_page = mock.MagicMock()
    failed_fresh_page.tab_id = 202
    failed_fresh_page.is_closed.return_value = False
    fake_ctx = mock.MagicMock()

    def _fake_open_both_fail(_url: str, **kwargs: Any) -> tuple[Any, Any, bool]:
        if kwargs.get("force_new"):
            return fake_ctx, failed_fresh_page, True
        return fake_ctx, wedged_page, False

    with (
        mock.patch.object(twin_bridge_client, "ensure_twin_bridge_session", return_value={"session_id": "s1", "browser": "chrome", "profile_directory": "Profile 12"}),
        mock.patch.object(twin_bridge_client.TwinBridgeClient, "ping", return_value=True),
        mock.patch.object(twin_bridge_client.TwinBridgeClient, "open_context_and_page", side_effect=_fake_open_both_fail),
        mock.patch("gchat_mcp.browser_bridge.set_agent_control_indicator"),
        mock.patch("gchat_mcp.browser_bridge.clear_agent_control_indicator"),
    ):
        with pytest.raises(RuntimeError, match="cdp.evaluate"):
            bridge.run_on_live_tab(
                "chrome",
                lambda _ctx, _pg, _tr: (_ for _ in ()).throw(
                    RuntimeError("TWiN's Bridge timed out waiting for 'cdp.evaluate' after 45s.")
                ),
                target_url="https://chat.google.com/u/0/",
                profile_directory="Profile 12",
                account_hint="kit@example.com",
                allow_fresh_tab_retry=True,
            )
    wedged_page.close.assert_called_once()
    failed_fresh_page.close.assert_called_once()
    assert bridge._tb_page is None

    # Part B: Cached _tb_page became unresponsive -> replaced cleanly and stale cached tab closed!
    stale_cached = mock.MagicMock()
    stale_cached.tab_id = 301
    stale_cached.is_closed.return_value = False
    stale_cached.is_responsive.return_value = False
    healthy_replacement = mock.MagicMock()
    healthy_replacement.tab_id = 302
    healthy_replacement.is_closed.return_value = False
    bridge._tb_session_id = "s1"
    bridge._tb_ctx = fake_ctx
    bridge._tb_page = stale_cached

    with (
        mock.patch.object(twin_bridge_client, "ensure_twin_bridge_session", return_value={"session_id": "s1", "browser": "chrome", "profile_directory": "Profile 12"}),
        mock.patch.object(twin_bridge_client.TwinBridgeClient, "ping", return_value=True),
        mock.patch.object(
            twin_bridge_client.TwinBridgeClient,
            "open_context_and_page",
            return_value=(fake_ctx, healthy_replacement, True),
        ) as mock_open_rep,
        mock.patch("gchat_mcp.browser_bridge.set_agent_control_indicator"),
        mock.patch("gchat_mcp.browser_bridge.clear_agent_control_indicator"),
    ):
        res = bridge.run_on_live_tab(
            "chrome",
            lambda _ctx, pg, _tr: {"tab_id": pg.tab_id},
            target_url="https://chat.google.com/u/0/",
            profile_directory="Profile 12",
            account_hint="kit@example.com",
        )
    assert res == {"tab_id": 302}
    assert 301 in (mock_open_rep.call_args.kwargs.get("exclude_tab_ids") or set())
    stale_cached.close.assert_called_once()
    healthy_replacement.close.assert_not_called()
    bridge.close()


def test_open_context_closes_inactive_wedged_tabs_only_when_opted_in() -> None:
    client = twin_bridge_client.TwinBridgeClient(mcp_id="test", session_id="s1")
    closed_ids: list[int] = []

    def _dispatch_close_wedged(action: str, params: dict[str, Any] | None = None, **_: Any) -> Any:
        p = dict(params or {})
        if action == "tabs.list":
            return {
                "tabs": [
                    {"id": 101, "url": "https://chat.google.com/app/chat/INACTIVE_STUCK", "status": "complete", "active": False},
                    {"id": 102, "url": "https://chat.google.com/app/chat/ACTIVE_STUCK", "status": "complete", "active": True},
                    {"id": 103, "url": "https://chat.google.com/app/chat/STILL_LOADING", "status": "loading", "active": False},
                ]
            }
        if action == "scripting.action":
            raise RuntimeError("TWiN's Bridge timed out waiting for 'scripting.action' after 3.5s.")
        if action == "tabs.ensure":
            return {"tab": {"id": 205, "url": "https://chat.google.com/u/0/", "status": "complete"}, "opened_new": True}
        if action == "tabs.close":
            closed_ids.append(int(p["tabId"]))
            return {"ok": True}
        raise AssertionError(f"Unexpected dispatch: {action} {params}")

    with mock.patch.object(client, "dispatch", side_effect=_dispatch_close_wedged):
        _ctx, page, opened_new = client.open_context_and_page(
            "https://chat.google.com/u/0/",
            match_prefixes=["https://chat.google.com/"],
            activate=False,
            close_wedged_tabs=True,
        )
    assert page.tab_id == 205
    assert opened_new is True
    assert closed_ids == [101]


def test_navigate_web_space_skips_goto_when_already_on_space_or_dirty(tmp_path: Path) -> None:
    store = auth.AccountStore(state_dir=tmp_path / "state")
    pol = policy.PrivacyPolicy(path=tmp_path / "state" / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=tmp_path / "vault", policy=pol)
    prof = auth.AccountProfile(alias="kit_gmail", mode="web", email="kit@example.com")
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)

    # 1. Already on target space -> zero click, zero goto!
    same_page = mock.MagicMock()
    same_page.evaluate.return_value = "https://chat.google.com/app/chat/AAQArJOD54w"
    client._navigate_web_space(same_page, prof, "spaces/AAQArJOD54w")
    same_page.goto.assert_not_called()

    # 2. Different space, not in sidebar, but tab has unsaved composer text -> refuse hard goto!
    dirty_page = mock.MagicMock()
    dirty_loc = mock.MagicMock()
    dirty_loc.count.return_value = 0
    dirty_page.locator.return_value.first = dirty_loc

    def _dirty_eval(script: str, _arg: Any = None) -> Any:
        s = str(script)
        if "location.href" in s:
            return "https://chat.google.com/app/chat/OTHER"
        if "data-group-id$=" in s:
            return False
        if "Audio Recording Dialog" in s:
            return True
        return None

    dirty_page.evaluate.side_effect = _dirty_eval
    with pytest.raises(RuntimeError, match="beforeunload guard"):
        client._navigate_web_space(dirty_page, prof, "spaces/NEWROOM")
    dirty_page.goto.assert_not_called()


def test_twin_bridge_focus_safe_defaults_and_opt_in_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", raising=False)
    client = twin_bridge_client.TwinBridgeClient(mcp_id="test", session_id="s1")

    dispatched: list[tuple[str, dict[str, Any]]] = []

    def _fake_dispatch(action: str, params: dict[str, Any] | None = None, **_: Any) -> Any:
        p = dict(params or {})
        dispatched.append((action, p))
        if action == "tabs.list":
            return {
                "tabs": [
                    {"id": 301, "url": "https://chat.google.com/u/0/app/chat/AAA", "status": "complete", "active": False}
                ]
            }
        if action == "scripting.action":
            return {"result": {"url": "https://chat.google.com/u/0/app/chat/AAA", "readyState": "complete"}}
        if action == "tabs.ensure":
            return {"tab": {"id": 302, "url": p.get("url", ""), "status": "complete"}, "opened_new": True}
        return {"ok": True}

    with mock.patch.object(client, "dispatch", side_effect=_fake_dispatch):
        # 1. Default ensure_tab -> activate=False
        tab, opened = client.ensure_tab("https://chat.google.com/u/0/")
        assert tab["id"] == 302 and opened is True
        assert dispatched[-1][0] == "tabs.ensure"
        assert dispatched[-1][1]["activate"] is False

        # 2. Default open_context_and_page (reusing existing tab) -> never calls tabs.activate
        dispatched.clear()
        ctx, page, opened_ctx = client.open_context_and_page("https://chat.google.com/u/0/")
        assert page.tab_id == 301 and opened_ctx is False
        assert [a for a, _ in dispatched if a == "tabs.activate"] == []

        # 3. Default open_context_and_page (opening new tab) -> passes activate=False to tabs.ensure
        dispatched.clear()
        _ctx2, page2, opened_new2 = client.open_context_and_page("https://chat.google.com/u/0/", force_new=True)
        assert page2.tab_id == 302 and opened_new2 is True
        ensure_calls = [p for a, p in dispatched if a == "tabs.ensure"]
        assert len(ensure_calls) == 1 and ensure_calls[0]["activate"] is False

        # 4. Default TwinBridgeContext.new_page -> activate=False
        dispatched.clear()
        ctx.new_page("https://chat.google.com/u/0/")
        assert dispatched[-1][0] == "tabs.ensure"
        assert dispatched[-1][1]["activate"] is False

        # 5. Explicit activate=True is honored
        dispatched.clear()
        client.open_context_and_page("https://chat.google.com/u/0/", activate=True)
        assert [a for a, _ in dispatched if a == "tabs.activate"] == ["tabs.activate"]

        dispatched.clear()
        client.ensure_tab("https://chat.google.com/u/0/", activate=True)
        assert dispatched[-1][1]["activate"] is True

        # 6. Env var opt-in ROSHI_GCHAT_ALLOW_FOCUS_STEAL=1 enables focus when desired
        monkeypatch.setenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", "1")
        dispatched.clear()
        client.open_context_and_page("https://chat.google.com/u/0/")
        assert [a for a, _ in dispatched if a == "tabs.activate"] == ["tabs.activate"]

        dispatched.clear()
        client.ensure_tab("https://chat.google.com/u/0/")
        assert dispatched[-1][1]["activate"] is True


def test_web_sync_merges_vaulted_spaces_and_preserves_names_on_collapsed_sidebar(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="lanternweft",
            mode="web",
            email="ai.lanternweft@gmail.com",
            extra={"auth_source": "live_browser_cdp", "browser": "chrome"},
        ),
        make_default=True,
    )

    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/DM_ERICH", "web_group_id": "dm/DM_ERICH", "display_name": "Erich", "space_type": "DIRECT_MESSAGE"},
        account_email=prof.email,
    )
    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/DM_KIT", "web_group_id": "dm/DM_KIT", "display_name": "Roshi's Kit", "space_type": "DIRECT_MESSAGE"},
        account_email=prof.email,
    )
    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/TWIN", "web_group_id": "space/TWIN", "display_name": "TWiN", "space_type": "SPACE"},
        account_email=prof.email,
    )

    fake_page = mock.MagicMock()
    fake_page.url = "https://chat.google.com/u/0/app/dm/DM_ERICH"
    fake_ctx = mock.MagicMock()
    fake_ctx.cookies.return_value = [{"name": "SAPISID", "value": "live-sapisid", "domain": ".google.com", "path": "/"}]
    mock_bridge = mock.MagicMock()
    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, fake_page, "twin_bridge")

    client = GoogleChatClient(
        store=store,
        policy=pol,
        vault=chat_vault,
        cdp_bridge=mock_bridge,
        allow_daemon_proxy=False,
    )

    collapsed_dom = [
        {
            "space_id": "spaces/DM_ERICH",
            "web_group_id": "dm/DM_ERICH",
            "display_name": "Go back",
            "space_type": "DIRECT_MESSAGE",
        }
    ]
    ensured_force_home: list[bool] = []
    navigated: list[str] = []

    def _fake_ensure(_ctx: Any, _pg: Any, _prof: Any, *, force_home: bool = False, **_kw: Any) -> None:
        ensured_force_home.append(force_home)

    with (
        mock.patch.object(client, "_ensure_chat_loaded", side_effect=_fake_ensure),
        mock.patch.object(client, "_extract_web_spaces", return_value=collapsed_dom),
        mock.patch.object(client, "_has_unsaved_chat_state", return_value=False),
        mock.patch.object(client, "_navigate_web_space", side_effect=lambda _pg, _pr, sid, **_kw: navigated.append(sid)),
        mock.patch.object(client, "_extract_web_messages", return_value=[]),
        mock.patch.object(client, "_persist_context_cookies"),
    ):
        results = client._web_sync_account_once(prof, max_spaces=30, max_messages_per_space=25)

    assert True in ensured_force_home
    assert set(navigated) == {"spaces/DM_ERICH", "spaces/DM_KIT", "spaces/TWIN"}
    by_id = {r["space_id"]: r for r in results}
    assert by_id["spaces/DM_ERICH"]["display_name"] == "Erich"
    assert by_id["spaces/DM_KIT"]["display_name"] == "Roshi's Kit"
    assert by_id["spaces/TWIN"]["display_name"] == "TWiN"


def test_web_sync_skips_force_home_when_tab_has_unsaved_draft_state(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="lanternweft",
            mode="web",
            email="ai.lanternweft@gmail.com",
            extra={"auth_source": "live_browser_cdp", "browser": "chrome"},
        ),
        make_default=True,
    )

    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/DM_ERICH", "web_group_id": "dm/DM_ERICH", "display_name": "Erich", "space_type": "DIRECT_MESSAGE"},
        account_email=prof.email,
    )
    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/TWIN", "web_group_id": "space/TWIN", "display_name": "TWiN", "space_type": "SPACE"},
        account_email=prof.email,
    )

    fake_page = mock.MagicMock()
    fake_ctx = mock.MagicMock()
    mock_bridge = mock.MagicMock()
    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, fake_page, "twin_bridge")

    client = GoogleChatClient(
        store=store,
        policy=pol,
        vault=chat_vault,
        cdp_bridge=mock_bridge,
        allow_daemon_proxy=False,
    )

    ensured_force_home: list[bool] = []

    def _fake_ensure(_ctx: Any, _pg: Any, _prof: Any, *, force_home: bool = False, **_kw: Any) -> None:
        ensured_force_home.append(force_home)

    with (
        mock.patch.object(client, "_ensure_chat_loaded", side_effect=_fake_ensure),
        mock.patch.object(client, "_extract_web_spaces", return_value=[]),
        mock.patch.object(client, "_has_unsaved_chat_state", return_value=True),
        mock.patch.object(client, "_persist_context_cookies"),
    ):
        listed = client._web_list_spaces_once(prof)

    assert ensured_force_home == [False]
    assert {sp["space_id"] for sp in listed} == {"spaces/DM_ERICH", "spaces/TWIN"}


def test_navigate_web_space_soft_refreshes_parked_tab_without_reload(tmp_path: Path) -> None:
    store = auth.AccountStore(state_dir=tmp_path / "state")
    pol = policy.PrivacyPolicy(path=tmp_path / "state" / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=tmp_path / "vault", policy=pol)
    prof = auth.AccountProfile(alias="lanternweft", mode="web", email="ai.lanternweft@gmail.com")
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)

    parked_page = mock.MagicMock()
    eval_scripts: list[str] = []

    def _eval(script: str, _arg: Any = None) -> Any:
        s = str(script)
        eval_scripts.append(s)
        if "location.href" in s:
            return "https://chat.google.com/u/0/app/dm/DM_ERICH"
        if "jump to bottom" in s:
            return {"moved": True, "method": "scroll_bottom"}
        return None

    parked_page.evaluate.side_effect = _eval
    client._navigate_web_space(parked_page, prof, "spaces/DM_ERICH")

    parked_page.goto.assert_not_called()
    parked_page.reload.assert_not_called()
    assert any("jump to bottom" in s for s in eval_scripts)
    parked_page.wait_for_timeout.assert_called_once_with(350)


def test_get_twin_bridge_status_retries_transient_error_and_uses_safe_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import inspect
    import io
    import json as _json

    sig = inspect.signature(twin_bridge_client.get_twin_bridge_status)
    assert float(sig.parameters["timeout"].default) >= 3.0

    shared = tmp_path / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    (shared / "twin_bridge_auth.json").write_text(
        _json.dumps({"port": 8790, "token": "t", "allowed_extension_ids": ["ext1"]}),
        encoding="utf-8",
    )
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path))

    seen_timeouts: list[float] = []

    class _FakeResp:
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_: Any) -> None:
            return None

        def read(self) -> bytes:
            return _json.dumps({"server_manager_online": True, "sessions": []}).encode("utf-8")

    class _FakeOpener:
        def open(self, _req: Any, timeout: float = 0.0) -> _FakeResp:
            seen_timeouts.append(float(timeout))
            if len(seen_timeouts) == 1:
                raise TimeoutError("simulated slow /status")
            return _FakeResp()

    with (
        mock.patch.object(twin_bridge_client, "_loopback_opener", return_value=_FakeOpener()),
        mock.patch.object(twin_bridge_client.time, "sleep"),
    ):
        st = twin_bridge_client.get_twin_bridge_status(mcp_id="roshi-google-chat-mcp")

    assert st["server_manager_online"] is True
    assert len(seen_timeouts) == 2
    assert all(t >= 3.0 for t in seen_timeouts)


def test_ensure_twin_bridge_session_raises_when_paired_locally_and_status_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json as _json

    shared = tmp_path / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    (shared / "twin_bridge_auth.json").write_text(
        _json.dumps({"port": 8790, "token": "t", "allowed_extension_ids": ["ext1"]}),
        encoding="utf-8",
    )
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path))
    monkeypatch.delenv("ROSHI_ALLOW_CDP_FALLBACK", raising=False)

    with mock.patch.object(
        twin_bridge_client,
        "get_twin_bridge_status",
        return_value={"server_manager_online": False, "extension_installed": False, "sessions": []},
    ):
        with pytest.raises(twin_bridge_client.TwinBridgeInstalledButUnavailableError):
            twin_bridge_client.ensure_twin_bridge_session(
                "https://chat.google.com/u/0/",
                mcp_id="roshi-google-chat-mcp",
                raise_if_installed=True,
                state_dir=tmp_path / "gchat_state",
            )


def test_close_tab_safely_falls_back_to_cdp_target_close_on_hung_tabs_close() -> None:
    client = twin_bridge_client.TwinBridgeClient(mcp_id="test", session_id="s1")
    dispatched: list[tuple[str, dict[str, Any]]] = []

    def _dispatch(action: str, params: dict[str, Any] | None = None, **_: Any) -> Any:
        p = dict(params or {})
        dispatched.append((action, p))
        if action == "tabs.close":
            raise RuntimeError("TWiN's Bridge timed out waiting for 'tabs.close' after 5s.")
        if action == "cdp.command" and p.get("method") == "Target.getTargetInfo":
            return {"result": {"targetInfo": {"targetId": "TARGET-501"}}}
        if action == "cdp.command" and p.get("method") == "Target.closeTarget":
            raise RuntimeError("Detached while handling command.")
        raise AssertionError(f"Unexpected dispatch: {action} {p}")

    page = twin_bridge_client.TwinBridgePage(client, 501, initial_url="https://chat.google.com/u/0/app/home")
    with mock.patch.object(client, "dispatch", side_effect=_dispatch):
        page.close()

    assert page.is_closed() is True
    assert any(
        a == "cdp.command" and p.get("method") == "Target.closeTarget" and p.get("params", {}).get("targetId") == "TARGET-501"
        for a, p in dispatched
    )


def test_persistent_bridge_closes_temporary_force_new_retry_tab_when_not_watching(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ROSHI_ALLOW_CDP_FALLBACK", raising=False)
    bridge = PersistentCDPBridge(state_dir=tmp_path)

    stale_page = mock.MagicMock()
    stale_page.tab_id = 401
    stale_page.is_closed.return_value = False
    stale_page.is_responsive.return_value = False

    temp_retry_page = mock.MagicMock()
    temp_retry_page.tab_id = 402
    temp_retry_page.is_closed.return_value = False
    fake_ctx = mock.MagicMock()

    bridge._tb_session_id = "s1"
    bridge._tb_ctx = fake_ctx
    bridge._tb_page = stale_page

    with (
        mock.patch.object(
            twin_bridge_client,
            "ensure_twin_bridge_session",
            return_value={"session_id": "s1", "browser": "chrome", "profile_directory": "Profile 12"},
        ),
        mock.patch.object(twin_bridge_client.TwinBridgeClient, "ping", return_value=True),
        mock.patch.object(
            twin_bridge_client.TwinBridgeClient,
            "open_context_and_page",
            side_effect=[RuntimeError("initial open timeout"), (fake_ctx, temp_retry_page, True)],
        ),
        mock.patch("gchat_mcp.browser_bridge.set_agent_control_indicator"),
        mock.patch("gchat_mcp.browser_bridge.clear_agent_control_indicator"),
    ):
        res = bridge.run_on_live_tab(
            "chrome",
            lambda _ctx, pg, _tr: {"tab_id": pg.tab_id},
            target_url="https://chat.google.com/u/0/",
            keep_watching_badge=False,
            profile_directory="Profile 12",
            account_hint="kit@example.com",
        )

    assert res == {"tab_id": 402}
    stale_page.close.assert_called_once()
    temp_retry_page.close.assert_called_once()
    assert bridge._tb_page is None


def test_dm_direct_url_navigation_uses_app_chat_route(tmp_path: Path) -> None:
    store = auth.AccountStore(state_dir=tmp_path / "state")
    pol = policy.PrivacyPolicy(path=tmp_path / "state" / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=tmp_path / "vault", policy=pol)
    prof = auth.AccountProfile(alias="kit_gmail", mode="web", email="kit@example.com", authuser=2)
    chat_vault.upsert_space(
        prof.alias,
        {
            "space_id": "spaces/DM_ABC123",
            "web_group_id": "dm/DM_ABC123",
            "display_name": "Test DM",
            "space_type": "DIRECT_MESSAGE",
        },
        account_email=prof.email,
    )
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)

    nav_page = mock.MagicMock()
    loc = mock.MagicMock()
    loc.count.return_value = 0
    nav_page.locator.return_value.first = loc
    nav_page.evaluate.side_effect = [
        "https://chat.google.com/u/2/app/home",  # initial location.href
        False,  # sidebar DOM match
        False,  # dirty composer guard
    ]
    client._navigate_web_space(nav_page, prof, "spaces/DM_ABC123")
    nav_page.goto.assert_called_once_with(
        "https://chat.google.com/u/2/app/chat/DM_ABC123",
        wait_until="domcontentloaded",
        timeout=35_000,
    )

    assert_page = mock.MagicMock()
    hrefs = ["https://chat.google.com/u/2/app/home"] * 10 + ["https://chat.google.com/u/2/app/chat/DM_ABC123"]
    assert_page.evaluate.side_effect = hrefs
    final_url = client._assert_space_url_loaded(
        assert_page,
        prof,
        "spaces/DM_ABC123",
        web_group_id="dm/DM_ABC123",
        space_type="DIRECT_MESSAGE",
    )
    assert final_url == "https://chat.google.com/u/2/app/chat/DM_ABC123"
    assert_page.goto.assert_called_once_with(
        "https://chat.google.com/u/2/app/chat/DM_ABC123",
        wait_until="domcontentloaded",
        timeout=35_000,
    )


def test_vault_upsert_space_excludes_header_and_presence_labels(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)

    chat_vault.upsert_space(
        "assistant_acct",
        {"space_id": "spaces/DM_TEST_01", "display_name": "Alice", "space_type": "DIRECT_MESSAGE"},
        account_email="assistant@example.com",
    )

    for bogus in ("Go back", "Active", "Away", "Do not disturb", "Active now", "Unread", "Back", "Chat", "", "   ", "spaces/DM_TEST_01"):
        chat_vault.upsert_space(
            "assistant_acct",
            {"space_id": "spaces/DM_TEST_01", "display_name": bogus, "space_type": "DIRECT_MESSAGE"},
            account_email="assistant@example.com",
        )
        sp = chat_vault.resolve_space("spaces/DM_TEST_01", account="assistant_acct")
        assert sp is not None
        assert sp["display_name"] == "Alice"
        raw = json.loads(sp["raw_json"])
        assert raw["display_name"] == "Alice"

    # Brand-new space with chrome label stores space_id instead of bogus label
    chat_vault.upsert_space(
        "assistant_acct",
        {"space_id": "spaces/DM_NEW_02", "display_name": "Go back", "space_type": "DIRECT_MESSAGE"},
        account_email="assistant@example.com",
    )
    new_sp = chat_vault.resolve_space("spaces/DM_NEW_02", account="assistant_acct")
    assert new_sp is not None
    assert new_sp["display_name"] == "spaces/DM_NEW_02"

    # touch_space_synced on missing space never persists "Active" / "Go back"
    chat_vault.touch_space_synced("assistant_acct", "spaces/DM_TOUCH_03", display_name="Active")
    touched = chat_vault.resolve_space("spaces/DM_TOUCH_03", account="assistant_acct")
    assert touched is not None
    assert touched["display_name"] == "spaces/DM_TOUCH_03"

    # Previously corrupted row heals automatically on next real display_name
    with chat_vault._connect() as conn:
        conn.execute(
            "UPDATE spaces SET display_name = 'Go back' WHERE space_key = ?",
            ("assistant_acct::spaces/DM_TEST_01",),
        )
    chat_vault.upsert_space(
        "assistant_acct",
        {"space_id": "spaces/DM_TEST_01", "display_name": "spaces/DM_TEST_01", "space_type": "DIRECT_MESSAGE"},
    )
    assert chat_vault.resolve_space("spaces/DM_TEST_01", account="assistant_acct")["display_name"] == "spaces/DM_TEST_01"
    chat_vault.upsert_space(
        "assistant_acct",
        {"space_id": "spaces/DM_TEST_01", "display_name": "Alice", "space_type": "DIRECT_MESSAGE"},
    )
    assert chat_vault.resolve_space("spaces/DM_TEST_01", account="assistant_acct")["display_name"] == "Alice"

    # Real names merely containing presence/nav words must NOT be excluded
    for real_name in ("Active Learning", "Away Team", "Back to Basics"):
        assert vault.is_excluded_space_display_name(real_name) is False


def test_resolve_live_space_target_never_clobbers_vault_name_with_chrome_labels(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)

    prof = store.upsert_account(
        auth.AccountProfile(
            alias="assistant_acct",
            mode="web",
            email="assistant@example.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    # Seed real display_name WITHOUT web_group_id so _resolve_live_space_target must fall back to sidebar scrape
    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/DM_TEST_01", "display_name": "Alice", "space_type": "DIRECT_MESSAGE"},
        account_email=prof.email,
    )
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)
    fake_page = mock.MagicMock()
    fake_ctx = mock.MagicMock()

    for chrome_label in ("Go back", "Active", "Away", "Do not disturb"):
        bad_dom = [
            {
                "space_id": "spaces/DM_TEST_01",
                "web_group_id": "dm/DM_TEST_01",
                "display_name": chrome_label,
                "space_type": "DIRECT_MESSAGE",
            }
        ]
        with mock.patch.object(client, "_extract_web_spaces", return_value=bad_dom):
            sid, gid, stype, name = client._resolve_live_space_target(
                fake_ctx, fake_page, prof, "spaces/DM_TEST_01", from_live_browser=True
            )
            assert (sid, gid, stype, name) == ("spaces/DM_TEST_01", "dm/DM_TEST_01", "DIRECT_MESSAGE", "Alice")
            sp = chat_vault.resolve_space("spaces/DM_TEST_01", account=prof.alias)
            assert sp is not None and sp["display_name"] == "Alice"

    # Querying by a UI chrome label must never match a space whose DOM leaked that label
    leaked_dom = [
        {
            "space_id": "spaces/DM_OTHER_99",
            "web_group_id": "dm/DM_OTHER_99",
            "display_name": "Go back",
            "space_type": "DIRECT_MESSAGE",
        }
    ]
    with mock.patch.object(client, "_extract_web_spaces", return_value=leaked_dom):
        with pytest.raises(LookupError):
            client._resolve_live_space_target(fake_ctx, fake_page, prof, "Go back", from_live_browser=True)
        with pytest.raises(LookupError):
            client._resolve_live_space_target(fake_ctx, fake_page, prof, "Active", from_live_browser=True)


def test_extract_web_spaces_js_excludes_header_labels_and_prefers_sidebar() -> None:
    import shutil
    import subprocess

    node_exe = shutil.which("node")
    if not node_exe:
        pytest.skip("node not installed")

    captured_scripts: list[str] = []

    class _CapturePage:
        def evaluate(self, script: str) -> Any:
            captured_scripts.append(script)
            return []

    GoogleChatClient._extract_web_spaces(_CapturePage())
    assert len(captured_scripts) == 1
    js_fn = captured_scripts[0]

    harness = (
        "const makeEl = (attrs, text, buttons = [], role = '', inMain = false) => ({\n"
        "  getAttribute: (k) => (k === 'role' ? role : (attrs[k] || '')),\n"
        "  innerText: text,\n"
        "  closest: (sel) => (sel === '[role=\"main\"]' && inMain ? {} : null),\n"
        "  querySelectorAll: (sel) => (sel.includes('button') ? buttons : []),\n"
        "});\n"
        "const goBackBtn = { getAttribute: (k) => (k === 'aria-label' ? 'Go back' : ''), innerText: 'Go back' };\n"
        "const els = [\n"
        "  makeEl({ 'data-group-id': 'dm/DM_TEST_01', 'aria-label': 'Go back' }, 'Go back\\nActive\\nAlice Main\\nDo not disturb', [goBackBtn], 'main', true),\n"
        "  makeEl({ 'data-group-id': 'dm/DM_TEST_01', 'aria-label': '' }, 'Away\\nAlice Sidebar', [], '', false),\n"
        "  makeEl({ 'data-group-id': 'dm/DM_ONLY_CHROME', 'aria-label': 'Go back' }, 'Go back\\nActive\\nAway\\nDo not disturb', [goBackBtn], 'main', true),\n"
        "];\n"
        "globalThis.document = { querySelectorAll: () => els };\n"
        f"const res = ({js_fn})();\n"
        "console.log(JSON.stringify(res));\n"
    )
    proc = subprocess.run([node_exe, "-e", harness], capture_output=True, text=True, timeout=10, check=True)
    parsed = json.loads(proc.stdout.strip())
    by_id = {sp["space_id"]: sp for sp in parsed}
    assert by_id["spaces/DM_TEST_01"]["display_name"] == "Alice Sidebar"
    assert by_id["spaces/DM_ONLY_CHROME"]["display_name"] == ""

