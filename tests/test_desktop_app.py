"""Unit tests for Roshi's Google Chat MCP Native Desktop App Dashboard & PWA Installer (Rule 12)."""

from __future__ import annotations

import io
import json
import re
import struct
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from gchat_mcp import cli, desktop_app, hosting, server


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


def _isolate_user_dirs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    fake_home = tmp_path / "home"
    fake_appdata = fake_home / "AppData" / "Roaming"
    (fake_home / "Desktop").mkdir(parents=True, exist_ok=True)
    fake_appdata.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("APPDATA", str(fake_appdata))
    monkeypatch.setenv("ROSHI_GCHAT_STATE_DIR", str(tmp_path / "state"))
    return fake_home, fake_appdata


def test_manifest_service_worker_and_install_widget() -> None:
    manifest = desktop_app.build_manifest_json()
    assert manifest["name"] == "Roshi's Google Chat"
    assert manifest["short_name"] == "Roshi Chat"
    assert manifest["id"] == "https://roshi.chat.local/"
    assert manifest["display"] == "standalone"
    assert manifest["theme_color"] == "#08101c"
    assert manifest["icons"][0]["src"] == "/assets/logo.png"

    assert "serviceWorker" not in desktop_app.SERVICE_WORKER_JS
    assert "skipWaiting" in desktop_app.SERVICE_WORKER_JS

    widget = desktop_app.render_app_install_widget()
    assert "Install Roshi&#x27;s Google Chat as a Local Desktop App" in widget or "Install Roshi's Google Chat as a Local Desktop App" in widget
    assert "https://roshi.chat.local/" in widget
    assert "beforeinstallprompt" in widget
    assert "/api/v1/app/install" in widget
    assert "/api/v1/app/dismiss-install" in widget
    assert "Not now" in widget
    assert "Install App" in widget
    assert not re.search(r"http://127\.0\.0\.1:\d+", widget)


def test_png_to_ico_from_repo_logo(tmp_path: Path) -> None:
    ico_out = tmp_path / "app_icon.ico"
    res = desktop_app.png_to_ico(desktop_app.DEFAULT_LOGO_PATH, ico_out)
    assert res == ico_out
    raw = ico_out.read_bytes()
    reserved, ico_type, count = struct.unpack("<HHH", raw[:6])
    assert (reserved, ico_type, count) == (0, 1, 1)
    assert raw[22:30] == b"\x89PNG\r\n\x1a\n"


def test_find_and_install_local_desktop_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home, fake_appdata = _isolate_user_dirs(tmp_path, monkeypatch)
    state_dir = tmp_path / "state"

    # Initially not installed
    st0 = desktop_app.find_installed_pwa_or_app(state_dir=state_dir)
    assert st0["installed"] is False
    assert st0["canonical_url"] == "https://roshi.chat.local/"

    # Discover an existing Chrome Apps PWA shortcut on Windows
    if desktop_app.sys.platform == "win32":
        chrome_apps = fake_appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Chrome Apps"
        chrome_apps.mkdir(parents=True, exist_ok=True)
        pwa_lnk = chrome_apps / "Roshi Chat.lnk"
        pwa_lnk.write_bytes(b"fake-lnk")
        st_pwa = desktop_app.find_installed_pwa_or_app(state_dir=state_dir)
        assert st_pwa["installed"] is True
        assert st_pwa["source"] == "pwa_shortcut"
        assert st_pwa["launch_path"] == str(pwa_lnk)
        pwa_lnk.unlink()

    # Install local desktop app cleanly into isolated dirs
    def _fake_win_lnk(shortcut_path: Path, **_kw: Any) -> Path:
        shortcut_path.parent.mkdir(parents=True, exist_ok=True)
        shortcut_path.write_bytes(b"fake-roshi-lnk")
        return shortcut_path

    with (
        mock.patch.object(desktop_app, "find_app_mode_browser", return_value=(r"C:\fake\msedge.exe", "Microsoft Edge")),
        mock.patch.object(desktop_app, "_create_windows_lnk", side_effect=_fake_win_lnk),
    ):
        res = desktop_app.install_local_desktop_app(
            state_dir=state_dir,
            create_desktop_shortcut=True,
        )
        assert res["status"] == "installed"
        assert res["installed"] is True
        assert res["canonical_url"] == "https://roshi.chat.local/"
        assert (state_dir / "app_install.json").is_file()
        assert (state_dir / "app_icon.ico").is_file()
        assert len(res["shortcut_paths"]) >= 1
        for sp in res["shortcut_paths"]:
            assert Path(sp).exists()

        st1 = desktop_app.find_installed_pwa_or_app(state_dir=state_dir)
        assert st1["installed"] is True
        assert st1["launch_path"] is not None


def test_open_dashboard_window_prefers_installed_then_chromeless_and_delegates_exebox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home, _ = _isolate_user_dirs(tmp_path, monkeypatch)
    state_dir = tmp_path / "state"
    mgr = hosting.HostingManager(state_dir=state_dir, status_provider=lambda: {"accounts_count": 1})

    try:
        # 1. Not installed -> launches chromeless Edge/Chrome --app window and starts server
        fake_proc = mock.MagicMock(pid=4242)
        with (
            mock.patch.object(hosting, "register_async"),
            mock.patch.object(
                desktop_app,
                "get_desktop_session_info",
                return_value={"os": "win32", "desktop_name": "Default", "is_interactive_default": True, "warning": ""},
            ),
            mock.patch.object(desktop_app, "find_app_mode_browser", return_value=(r"C:\fake\msedge.exe", "Microsoft Edge")),
            mock.patch.object(desktop_app, "_hostname_resolves", return_value=True),
            mock.patch.object(desktop_app, "_promote_dashboard_window"),
            mock.patch.object(desktop_app.subprocess, "Popen", return_value=fake_proc) as mock_popen,
        ):
            res = desktop_app.open_dashboard_window(
                port=0,
                state_dir=state_dir,
                hosting_manager=mgr,
            )
            assert res["launched"] is True
            assert res["launch_mode"] == "chromeless_app_window"
            assert res["canonical_url"] == "https://roshi.chat.local/"
            assert mgr.is_running is True
            called_cmd = mock_popen.call_args[0][0]
            assert "--app=https://roshi.chat.local/" in called_cmd
            assert "--window-size=1120,840" in called_cmd

        # 2. Installed shortcut present -> prefers launching installed PWA / desktop app directly!
        fake_lnk = fake_home / "Desktop" / "Roshi's Google Chat.lnk"
        fake_lnk.write_bytes(b"lnk")
        with (
            mock.patch.object(
                desktop_app,
                "get_desktop_session_info",
                return_value={"os": "win32", "desktop_name": "Default", "is_interactive_default": True, "warning": ""},
            ),
            mock.patch.object(desktop_app, "_launch_installed_shortcut", return_value=(True, None, "os.startfile")) as mock_launch,
            mock.patch.object(desktop_app, "_promote_dashboard_window"),
            mock.patch.object(desktop_app.subprocess, "Popen") as mock_popen,
        ):
            res2 = desktop_app.open_dashboard_window(
                state_dir=state_dir,
                hosting_manager=mgr,
            )
            assert res2["launched"] is True
            assert res2["launch_mode"] == "installed_pwa_or_app"
            mock_launch.assert_called_once()
            mock_popen.assert_not_called()

        # 3. Isolated Windows desktop (exebox-*) -> delegates via loopback POST /api/v1/app/open
        with (
            mock.patch.object(
                desktop_app,
                "get_desktop_session_info",
                return_value={
                    "os": "win32",
                    "desktop_name": "exebox-9999",
                    "is_interactive_default": False,
                    "warning": "isolated",
                },
            ),
            mock.patch.object(
                desktop_app,
                "_delegate_open_via_loopback",
                return_value={"status": "opened", "launched": True, "delegated_via_loopback": True},
            ) as mock_del,
        ):
            res3 = desktop_app.open_dashboard_window(
                state_dir=state_dir,
                hosting_manager=mgr,
            )
            assert res3["launched"] is True
            assert res3["delegated_via_loopback"] is True
            mock_del.assert_called_once()
    finally:
        mgr.stop()


def test_http_pwa_and_app_endpoints_and_loopback_security(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _isolate_user_dirs(tmp_path, monkeypatch)
    state_dir = tmp_path / "state"
    mgr = hosting.HostingManager(state_dir=state_dir, status_provider=lambda: {"accounts_count": 2})

    with mock.patch.object(hosting, "register_async"):
        mgr.start(port=0, bind_host="127.0.0.1")
        try:
            port = mgr.bound_port
            assert port and port > 0

            # Dashboard HTML injects manifest + install popup + ZERO raw 127.0.0.1 URLs
            code, html_body, _ = _http_call(port, "/")
            assert code == 200
            assert 'rel="manifest" href="/manifest.webmanifest"' in html_body
            assert "Install Roshi&#x27;s Google Chat as a Local Desktop App" in html_body or "Install Roshi's Google Chat as a Local Desktop App" in html_body
            assert not re.search(r"http://127\.0\.0\.1:\d+", html_body)

            # GET /manifest.webmanifest
            code, body, headers = _http_call(port, "/manifest.webmanifest")
            assert code == 200
            assert "application/manifest+json" in headers.get("Content-Type", "")
            manifest = json.loads(body)
            assert manifest["name"] == "Roshi's Google Chat"
            assert manifest["short_name"] == "Roshi Chat"

            # GET /sw.js
            code, body, headers = _http_call(port, "/sw.js")
            assert code == 200
            assert "javascript" in headers.get("Content-Type", "")
            assert headers.get("Service-Worker-Allowed") == "/"
            assert "skipWaiting" in body

            # GET /api/v1/app/status
            code, body, _ = _http_call(port, "/api/v1/app/status")
            assert code == 200
            st = json.loads(body)
            assert st["installed"] is False
            assert st["dismissed"] is False
            assert st["is_loopback_client"] is True
            assert st["canonical_url"] == "https://roshi.chat.local/"

            # POST /api/v1/app/dismiss-install (loopback allowed)
            code, body, _ = _http_call(port, "/api/v1/app/dismiss-install", method="POST", payload={"dismissed": True})
            assert code == 200
            assert json.loads(body)["app"]["dismissed"] is True

            # POST /api/v1/app/* strictly 403 for non-loopback clients even in intranet mode!
            mgr.enable_intranet(require_auth=False, rebind=False, sync_server_manager=False)
            for ep in ("/api/v1/app/install", "/api/v1/app/dismiss-install", "/api/v1/app/open"):
                code, _, _ = _http_call(port, ep, method="POST", payload={}, headers={"X-Forwarded-For": "192.168.1.44"})
                assert code == 403

            # Loopback POST /api/v1/app/install
            def _fake_win_lnk(shortcut_path: Path, **_kw: Any) -> Path:
                shortcut_path.parent.mkdir(parents=True, exist_ok=True)
                shortcut_path.write_bytes(b"lnk")
                return shortcut_path

            with (
                mock.patch.object(desktop_app, "find_app_mode_browser", return_value=(r"C:\fake\msedge.exe", "Microsoft Edge")),
                mock.patch.object(desktop_app, "_create_windows_lnk", side_effect=_fake_win_lnk),
            ):
                code, body, _ = _http_call(port, "/api/v1/app/install", method="POST", payload={"create_desktop_shortcut": True})
                assert code == 200
                inst = json.loads(body)
                assert inst["installed"] is True

            # Loopback POST /api/v1/app/open
            with mock.patch.object(hosting, "open_dashboard_window", return_value={"status": "opened", "launched": True}) as mock_open:
                code, body, _ = _http_call(port, "/api/v1/app/open", method="POST", payload={"prefer_installed": True})
                assert code == 200
                assert json.loads(body)["launched"] is True
                mock_open.assert_called_once()
        finally:
            mgr.stop()


def test_mcp_open_dashboard_tool_and_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _isolate_user_dirs(tmp_path, monkeypatch)
    tool_names = {t.name for t in server.mcp._tool_manager.list_tools()}
    assert "open_dashboard" in tool_names

    with mock.patch.object(server, "open_dashboard_window", return_value={"status": "opened", "launched": True}) as mock_srv_open:
        res = server.open_dashboard(prefer_installed=True)
        assert res["launched"] is True
        mock_srv_open.assert_called_once_with(prefer_installed=True, port=None)

    def _run_cli(args: list[str]) -> dict[str, Any]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(args)
        assert rc == 0
        return json.loads(buf.getvalue())

    with mock.patch.object(cli, "open_dashboard_window", return_value={"status": "opened", "launched": True}) as mock_cli_open:
        out = _run_cli(["hosting", "open-dashboard", "--no-prefer-installed"])
        assert out["launched"] is True
        mock_cli_open.assert_called_once_with(port=None, prefer_installed=False)

    with mock.patch.object(cli, "install_local_desktop_app", return_value={"status": "installed", "installed": True}) as mock_cli_inst:
        out = _run_cli(["hosting", "install-app", "--no-desktop-shortcut"])
        assert out["installed"] is True
        mock_cli_inst.assert_called_once()
        assert mock_cli_inst.call_args.kwargs["create_desktop_shortcut"] is False
