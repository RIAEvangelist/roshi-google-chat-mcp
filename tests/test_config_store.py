"""Tests for schema-versioned ConfigStore & crash-safe atomic JSON I/O."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from gchat_mcp import cli, server, twin_bridge_client
from gchat_mcp.config_store import (
    CONFIG_SCHEMA_VERSION,
    ConfigError,
    ConfigSchemaError,
    ConfigStore,
    atomic_write_json,
    get_effective_bool,
    read_json_file,
    validate_safe_write_path,
)


def test_show_is_read_only_and_returns_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "ROSHI_GCHAT_ALLOW_FOCUS_STEAL",
        "ROSHI_ALLOW_CDP_FALLBACK",
        "ROSHI_CDP_IDLE_DETACH_SEC",
        "ROSHI_GCHAT_SYNC_MAX_MESSAGES",
        "ROSHI_ACCOUNT",
        "AGY_ACCOUNT",
    ):
        monkeypatch.delenv(var, raising=False)

    cs = ConfigStore(state_dir=tmp_path)
    out = cs.show()
    assert out["schema_version"] == CONFIG_SCHEMA_VERSION
    assert out["exists"] is False
    assert not cs.path.exists()
    assert out["effective"]["allow_focus_steal"] is False
    assert out["effective"]["allow_cdp_fallback"] is False
    assert out["effective"]["sync_max_messages"] == 250
    assert out["sources"]["allow_focus_steal"] == "default"


def test_four_layer_precedence_and_null_inherits_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", raising=False)
    monkeypatch.delenv("ROSHI_GCHAT_SYNC_MAX_MESSAGES", raising=False)

    cs = ConfigStore(state_dir=tmp_path)

    # Layer 2: workspace override
    cs.set_value("allow_focus_steal", True)
    cs.set_value("sync_max_messages", 400)
    ws_view = cs.show()
    assert ws_view["exists"] is True
    assert ws_view["effective"]["allow_focus_steal"] is True
    assert ws_view["sources"]["allow_focus_steal"] == "workspace"
    assert ws_view["effective"]["sync_max_messages"] == 400

    # Layer 3: per-account override
    cs.set_value("allow_focus_steal", False, account="work")
    cs.set_value("sync_max_messages", 100, account="work")
    acct_view = cs.show(account="work")
    assert acct_view["effective"]["allow_focus_steal"] is False
    assert acct_view["sources"]["allow_focus_steal"] == "account"
    assert acct_view["effective"]["sync_max_messages"] == 100
    assert acct_view["sources"]["sync_max_messages"] == "account"

    # Unrelated account inherits workspace override
    other_view = cs.show(account="personal")
    assert other_view["effective"]["allow_focus_steal"] is True
    assert other_view["sources"]["allow_focus_steal"] == "workspace"

    # Explicit null in hand-edited JSON inherits parent (workspace)
    raw = json.loads(cs.path.read_text(encoding="utf-8"))
    raw["accounts"]["work"]["sync_max_messages"] = None
    cs.path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    inherited = cs.show(account="work")
    assert inherited["effective"]["sync_max_messages"] == 400
    assert inherited["sources"]["sync_max_messages"] == "workspace"

    # Reset via set_value(..., None) also inherits parent
    after_reset = cs.set_value("allow_focus_steal", None, account="work")
    assert after_reset["effective"]["allow_focus_steal"] is True
    assert after_reset["sources"]["allow_focus_steal"] == "workspace"

    # Layer 4: env var overrides account, workspace, and default
    monkeypatch.setenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", "0")
    monkeypatch.setenv("ROSHI_GCHAT_SYNC_MAX_MESSAGES", "75")
    env_view = cs.show(account="work")
    assert env_view["effective"]["allow_focus_steal"] is False
    assert env_view["sources"]["allow_focus_steal"] == "env"
    assert env_view["effective"]["sync_max_messages"] == 75
    assert env_view["sources"]["sync_max_messages"] == "env"


def test_validation_rejects_secrets_unknown_keys_bad_types_and_future_schema(tmp_path: Path) -> None:
    cs = ConfigStore(state_dir=tmp_path)

    for bad_key in ("access_token", "client_secret", "cookie_value", "unknown_flag"):
        with pytest.raises(ConfigError):
            cs.set_value(bad_key, "x")

    with pytest.raises(ConfigError):
        cs.set_value("sync_max_messages", True)
    with pytest.raises(ConfigError):
        cs.set_value("sync_max_messages", 0)
    with pytest.raises(ConfigError):
        cs.set_value("cdp_idle_detach_sec", 0.1)
    with pytest.raises(ConfigError):
        cs.set_value("allow_focus_steal", "maybe")

    for bad_acct in ("../escape", "CON", "a/b", "nul.txt"):
        with pytest.raises(ConfigError):
            cs.set_value("allow_focus_steal", False, account=bad_acct)

    # Future schema version refuses silent downgrade/corruption
    cs.path.write_text(json.dumps({"schemaVersion": 99, "defaults": {}}), encoding="utf-8")
    with pytest.raises(ConfigSchemaError):
        cs.show()


def test_utf8_bom_tolerant_read(tmp_path: Path) -> None:
    p = tmp_path / "config.json"
    p.write_bytes(b"\xef\xbb\xbf" + json.dumps({"schemaVersion": 1, "defaults": {"sync_max_messages": 123}}).encode("utf-8"))
    assert read_json_file(p)["defaults"]["sync_max_messages"] == 123
    cs = ConfigStore(state_dir=tmp_path)
    assert cs.show()["effective"]["sync_max_messages"] == 123


def test_atomic_write_json_uses_fsync_and_cleans_up_on_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fsync_calls: list[int] = []
    real_fsync = os.fsync

    def tracking_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", tracking_fsync)
    target = tmp_path / "state.json"
    atomic_write_json(target, {"ok": True}, root=tmp_path)
    assert len(fsync_calls) == 1
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]

    # On replace failure, temp file is cleaned up and original file stays intact
    def fail_replace(src: Path, dst: Path) -> None:
        raise OSError("simulated disk error")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="simulated disk error"):
        atomic_write_json(target, {"ok": False}, root=tmp_path)
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_path_guards_block_windows_reserved_names_symlinks_and_escapes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for bad in ("CON", "NUL", "PRN.json", "COM1.tmp", "LPT9", "trailing.", "trailing "):
        with pytest.raises(ConfigError):
            validate_safe_write_path(tmp_path / bad, root=tmp_path)

    with pytest.raises(ConfigError):
        validate_safe_write_path(tmp_path.parent / "outside.json", root=tmp_path)

    target = tmp_path / "linked.json"
    monkeypatch.setattr(os.path, "islink", lambda p: Path(p) == target)
    with pytest.raises(ConfigError, match="symlink"):
        atomic_write_json(target, {"blocked": True}, root=tmp_path)


def test_twin_bridge_helpers_honor_config_and_env_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", raising=False)
    monkeypatch.delenv("ROSHI_ALLOW_CDP_FALLBACK", raising=False)
    monkeypatch.setenv("ROSHI_GCHAT_STATE_DIR", str(tmp_path))

    assert twin_bridge_client._focus_steal_allowed_by_env(state_dir=tmp_path) is False
    assert twin_bridge_client._cdp_fallback_forced_by_env(state_dir=tmp_path) is False

    cs = ConfigStore(state_dir=tmp_path)
    cs.set_value("allow_focus_steal", True)
    cs.set_value("allow_cdp_fallback", True)
    assert twin_bridge_client._focus_steal_allowed_by_env(state_dir=tmp_path) is True
    assert twin_bridge_client._cdp_fallback_forced_by_env(state_dir=tmp_path) is True
    assert get_effective_bool("allow_focus_steal", state_dir=tmp_path) is True

    # Env var wins over config.json
    monkeypatch.setenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", "0")
    assert twin_bridge_client._focus_steal_allowed_by_env(state_dir=tmp_path) is False


def test_cli_and_mcp_manage_config_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ROSHI_GCHAT_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("ROSHI_GCHAT_SYNC_MAX_MESSAGES", raising=False)

    assert cli.main(["config", "show"]) == 0
    initial = json.loads(capsys.readouterr().out)
    assert initial["effective"]["sync_max_messages"] == 250

    assert cli.main(["config", "set", "sync_max_messages", "300"]) == 0
    updated = json.loads(capsys.readouterr().out)
    assert updated["effective"]["sync_max_messages"] == 300
    assert updated["sources"]["sync_max_messages"] == "workspace"

    assert cli.main(["config", "set", "sync_max_messages", "120", "--account", "team"]) == 0
    acct = json.loads(capsys.readouterr().out)
    assert acct["effective"]["sync_max_messages"] == 120
    assert acct["sources"]["sync_max_messages"] == "account"

    assert cli.main(["config", "reset", "sync_max_messages", "--account", "team"]) == 0
    reset = json.loads(capsys.readouterr().out)
    assert reset["effective"]["sync_max_messages"] == 300
    assert reset["sources"]["sync_max_messages"] == "workspace"

    # Invalid key exits non-zero cleanly
    assert cli.main(["config", "set", "api_secret", "nope"]) == 2
    err = json.loads(capsys.readouterr().out)
    assert err["status"] == "error"

    # MCP manage_config tool uses store.state_dir
    monkeypatch.setattr(server.store, "state_dir", tmp_path)
    mcp_res = server.manage_config(action="set", key="preferred_browser", value="chrome")
    assert mcp_res["effective"]["preferred_browser"] == "chrome"
    assert mcp_res["sources"]["preferred_browser"] == "workspace"


def test_all_six_config_keys_and_per_account_threading_work_at_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gchat_mcp import auth, browser_bridge, client as gclient, policy, voice_web
    from gchat_mcp.config_store import DEFAULT_STATE_DIR, resolve_state_dir
    from gchat_mcp.vault import ChatVault

    for var in (
        "ROSHI_GCHAT_ALLOW_FOCUS_STEAL",
        "ROSHI_ALLOW_CDP_FALLBACK",
        "ROSHI_CDP_IDLE_DETACH_SEC",
        "ROSHI_GCHAT_SYNC_MAX_MESSAGES",
        "ROSHI_ACCOUNT",
        "AGY_ACCOUNT",
    ):
        monkeypatch.delenv(var, raising=False)

    # 3) Single canonical DEFAULT_STATE_DIR shared by config_store & policy
    assert policy.DEFAULT_STATE_DIR is DEFAULT_STATE_DIR
    monkeypatch.setenv("ROSHI_GCHAT_STATE_DIR", str(tmp_path))
    assert auth._resolve_prefs_state_dir() == resolve_state_dir() == tmp_path

    cs = ConfigStore(state_dir=tmp_path)

    # 1a) cdp_idle_detach_sec wired into PersistentCDPBridge
    bridge = browser_bridge.PersistentCDPBridge(state_dir=tmp_path)
    assert bridge._effective_idle_cdp_detach_seconds() == 20.0
    cs.set_value("cdp_idle_detach_sec", 45.5)
    assert bridge._effective_idle_cdp_detach_seconds() == 45.5

    # 1b) preferred_browser wired into auth.get_preferred_browser (workspace + per-account)
    cs.set_value("preferred_browser", "brave")
    assert auth.get_preferred_browser(tmp_path) == "brave"
    cs.set_value("preferred_browser", "chrome", account="work")
    assert auth.get_preferred_browser(tmp_path, account="work") == "chrome"
    assert auth.get_preferred_browser(tmp_path, account="personal") == "brave"

    # 1c) default_account wired into AccountStore.get_default_alias
    acct_store = auth.AccountStore(state_dir=tmp_path)
    acct_store.upsert_account(
        auth.AccountProfile(alias="personal", mode="web", email="p@example.com"),
        make_default=True,
    )
    acct_store.upsert_account(
        auth.AccountProfile(alias="work", mode="web", email="w@example.com"),
        make_default=False,
    )
    assert acct_store.get_default_alias() == "personal"
    cs.set_value("default_account", "work")
    assert acct_store.get_default_alias() == "work"

    # 1d) sync_max_messages wired into GoogleChatClient.sync_space (workspace + per-account)
    cs.set_value("sync_max_messages", 80)
    cs.set_value("sync_max_messages", 35, account="work")
    pol = policy.PrivacyPolicy(path=tmp_path / "privacy_policy.json")
    vlt = ChatVault(vault_dir=tmp_path / "vault", policy=pol)
    gc = gclient.GoogleChatClient(store=acct_store, policy=pol, vault=vlt)
    seen_limits: list[tuple[str, int]] = []

    def fake_fetch(space_id: str, *, account: str | None = None, max_messages: int = 500) -> list[dict]:
        seen_limits.append((str(account), int(max_messages)))
        return []

    monkeypatch.setattr(gc, "fetch_messages_live", fake_fetch)
    gc.sync_space("spaces/S1", account="personal", download_media=False)
    gc.sync_space("spaces/S1", account="work", download_media=False)
    gc.sync_space("spaces/S1", account="work", max_messages=12, download_media=False)
    assert seen_limits == [("personal", 80), ("work", 35), ("work", 12)]

    # 2) Per-account state_dir + account_hint threading in TwinBridgeClient & bring_tab_to_front_if_allowed
    cs.set_value("allow_focus_steal", False)
    cs.set_value("allow_focus_steal", True, account="work")

    captured_activates: list[bool] = []

    def fake_dispatch(self, action, params=None, **kwargs):
        if action == "tabs.ensure":
            captured_activates.append(bool((params or {}).get("activate")))
            return {"tab": {"id": 7, "url": "https://chat.google.com/"}, "opened_new": False}
        if action == "cdp.command":
            return {"ok": True}
        return {}

    monkeypatch.setattr(twin_bridge_client.TwinBridgeClient, "dispatch", fake_dispatch)
    tb_personal = twin_bridge_client.TwinBridgeClient(
        account_hint="personal", state_dir=tmp_path
    )
    tb_work = twin_bridge_client.TwinBridgeClient(
        account_hint="work", state_dir=tmp_path
    )
    tb_personal.ensure_tab("https://chat.google.com/")
    tb_work.ensure_tab("https://chat.google.com/")
    assert captured_activates == [False, True]

    class FakePage:
        def __init__(self, client_obj):
            self.client = client_obj
            self.tab_id = 7

    assert voice_web.bring_tab_to_front_if_allowed(FakePage(tb_personal)) is False
    assert voice_web.bring_tab_to_front_if_allowed(FakePage(tb_work)) is True

