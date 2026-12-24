"""Zero-PII unit tests for fast sidebar unread-first probing, Emissary cadence registration,
and Antigravity conversation auto-star / unstar lifecycle in roshi-google-chat-mcp.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from gchat_mcp import cli, fast_probe, server, watcher as watcher_mod
from gchat_mcp.auth import AccountProfile, AccountStore
from gchat_mcp.client import GoogleChatClient
from gchat_mcp.policy import PrivacyPolicy
from gchat_mcp.vault import ChatVault


def _build_env(tmp_path: Path):
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    policy = PrivacyPolicy(path=state_dir / "privacy_policy.json")
    store = AccountStore(state_dir=state_dir)
    vault = ChatVault(vault_dir=vault_dir, policy=policy)
    client = GoogleChatClient(store=store, policy=policy, vault=vault, allow_daemon_proxy=False)
    watch = watcher_mod.ChatWatchEngine(client=client, vault=vault, policy=policy, state_dir=state_dir)
    return state_dir, vault_dir, policy, store, vault, client, watch


def test_normalize_text_and_delta_hash_stability() -> None:
    sample_a = (
        "Team Room\n"
        "History is on\n"
        "Alice\n"
        "3 min\n"
        "Unread\n"
        "Build finished cleanly!\n"
        "Add reaction1\n"
        "Message viewed by everyone. Press tab to navigate to the read receipts list.\n"
        "Bob is typing\n"
        "EditReply in threadMore actions\n"
        "Google Workspace tools Formatting options draft text"
    )
    sample_b = (
        "Team Room\n"
        "History is on\n"
        "Alice\n"
        "12:41 PM\n"
        "Build finished cleanly!\n"
        "Add reaction2\n"
        "Formatting options another draft"
    )
    sample_c = sample_b.replace("Build finished cleanly!", "New urgent message arrived!")

    norm_a = fast_probe.normalize_text_for_hash(sample_a)
    norm_b = fast_probe.normalize_text_for_hash(sample_b)
    assert "History is on" in norm_a
    assert "Build finished cleanly!" in norm_a
    assert "draft text" not in norm_a
    assert "Bob is typing" not in norm_a
    assert norm_a == norm_b
    assert fast_probe.compute_delta_hash(sample_a) == fast_probe.compute_delta_hash(sample_b)
    assert fast_probe.compute_delta_hash(sample_c) != fast_probe.compute_delta_hash(sample_b)

    # Trailing compose-box "History is on" IS stripped without touching earlier messages
    long_body = ("Earlier chat line. " * 25) + "Latest real message."
    with_footer = long_body + "\nHistory is on"
    assert fast_probe.compute_delta_hash(with_footer) == fast_probe.compute_delta_hash(long_body)


def test_plan_spaces_unread_first_hot_cold_and_fallbacks() -> None:
    spaces = [
        {"space_id": "spaces/HOT111", "display_name": "Ops Room"},
        {"space_id": "spaces/DORM222", "display_name": "Archive Room"},
        {"space_id": "spaces/UNR333", "display_name": "Project Beta"},
        {"space_id": "spaces/COLD444", "display_name": "New Room"},
    ]
    prev = {
        "spaces/HOT111": {"hash": "aaaa"},
        "spaces/DORM222": {"hash": "bbbb"},
        "spaces/UNR333": {"hash": "cccc"},
    }
    probe = {
        "curUrl": "https://chat.google.com/u/0/app/chat/UNR333",
        "sidebarVisible": True,
        "matchedUnread": ["spaces/UNR333"],
        "unmappedUnread": [],
        "unreadBadges": ["Project Beta unread"],
    }

    selected, skipped, meta = fast_probe.plan_spaces_to_scan(
        spaces, probe, prev, hot_spaces=["spaces/HOT111"]
    )
    assert meta["full_sweep"] is False
    # Mounted active space UNR333 comes FIRST to save one SPA navigation!
    assert [s["space_id"] for s in selected] == ["spaces/UNR333", "spaces/HOT111", "spaces/COLD444"]
    assert [s["space_id"] for s in skipped] == ["spaces/DORM222"]

    # Unmapped unread badge triggers full sweep fallback so unknown rooms are never missed
    probe_unmapped = {**probe, "unmappedUnread": ["Secret Unmapped unread"]}
    sel_all, skip_none, meta_unm = fast_probe.plan_spaces_to_scan(
        spaces, probe_unmapped, prev, hot_spaces=["spaces/HOT111"]
    )
    assert meta_unm["full_sweep"] is True
    assert meta_unm["fallback_reason"] == "unmapped_unread"
    assert len(sel_all) == 4
    assert skip_none == []

    # Collapsed/missing sidebar also falls back to full sweep
    sel_col, skip_col, meta_col = fast_probe.plan_spaces_to_scan(spaces, None, prev)
    assert meta_col["full_sweep"] is True
    assert meta_col["fallback_reason"] == "sidebar_unavailable"
    assert len(sel_col) == 4
    assert skip_col == []

    # Explicit force_all=True sweeps all spaces
    sel_force, _, meta_force = fast_probe.plan_spaces_to_scan(
        spaces, probe, prev, hot_spaces=["spaces/HOT111"], force_all=True
    )
    assert meta_force["fallback_reason"] == "force_all"
    assert len(sel_force) == 4


def test_web_fast_probe_skips_dormant_and_unchanged_hot_rooms(tmp_path: Path, monkeypatch) -> None:
    state_dir, _vault_dir, _policy, store, vault, client, _watch = _build_env(tmp_path)
    store.upsert_account(
        AccountProfile(
            alias="acct_a",
            mode="web",
            email="alice@example.com",
            authuser=0,
            extra={"auth_source": "isolated_profile"},
        )
    )
    spaces = [
        {"space_id": "spaces/HOTROOM", "web_group_id": "space/HOTROOM", "display_name": "Hot Room", "space_type": "SPACE"},
        {"space_id": "spaces/DORMANT", "web_group_id": "space/DORMANT", "display_name": "Dormant Room", "space_type": "SPACE"},
        {"space_id": "spaces/UNREADR", "web_group_id": "space/UNREADR", "display_name": "Unread Room", "space_type": "SPACE"},
    ]
    for sp in spaces:
        vault.upsert_space("acct_a", sp, account_email="alice@example.com")

    hot_tail = "Hot Room\nAlice\n2 min\nStill quiet here"
    snap_path = state_dir / "fast_probe_snapshots_acct_a.json"
    fast_probe.save_probe_snapshots(
        snap_path,
        {
            "spaces/HOTROOM": {"name": "Hot Room", "hash": fast_probe.compute_delta_hash(hot_tail), "unread_badges": []},
            "spaces/DORMANT": {"name": "Dormant Room", "hash": "oldhash123456789", "unread_badges": []},
            "spaces/UNREADR": {"name": "Unread Room", "hash": "prevunreadhash00", "unread_badges": []},
        },
    )

    navigated: list[str] = []
    extracted: list[str] = []

    class _FakePage:
        def __init__(self) -> None:
            self.url = "https://chat.google.com/u/0/app/chat/HOTROOM"

        def evaluate(self, js: str, arg: Any = None):
            if "matchedUnread" in js:
                return {
                    "curUrl": self.url,
                    "sidebarVisible": True,
                    "matchedUnread": ["spaces/UNREADR"],
                    "unmappedUnread": [],
                    "unreadBadges": ["Unread Room unread"],
                }
            if "const dg = String" in js:
                slug = str((arg or {}).get("slug") or "")
                if slug == "HOTROOM":
                    return {"ready": True, "title": "Hot Room", "url": self.url, "unread_badges": [], "tail": hot_tail}
                if slug == "UNREADR":
                    return {"ready": True, "title": "Unread Room", "url": self.url, "unread_badges": ["Unread Room unread"], "tail": "Unread Room\nBob\nJust now\nPing!"}
            return ""

    fake_page = _FakePage()

    def _fake_run_web_page(_prof, cb, **_kw):
        return cb(object(), fake_page, "twin_bridge")

    monkeypatch.setattr(client, "_run_web_page", _fake_run_web_page)
    monkeypatch.setattr(client, "_ensure_chat_loaded", lambda *_a, **_kw: None)
    monkeypatch.setattr(client, "_collect_web_spaces_for_account", lambda *_a, **_kw: spaces)
    monkeypatch.setattr(client, "_persist_context_cookies", lambda *_a, **_kw: None)

    def _fake_nav(_page, _prof, sid, **_kw):
        navigated.append(sid)
        fake_page.url = f"https://chat.google.com/u/0/app/chat/{sid.replace('spaces/', '')}"

    def _fake_extract(_page, _prof, sid, sname, limit=30):
        extracted.append(sid)
        return [
            {
                "account": "acct_a",
                "account_email": "alice@example.com",
                "space_id": sid,
                "space_name": sname,
                "message_id": f"{sid}/messages/m_new_1",
                "thread_id": f"{sid}/threads/t1",
                "sender_id": "bob",
                "sender_name": "Bob",
                "sender_email": "bob@example.com",
                "sender_type": "HUMAN",
                "is_outgoing": False,
                "create_time": "2026-12-24T05:00:00Z",
                "create_time_ms": 1_798_088_400_000,
                "text": "Ping!",
                "formatted_text": "Ping!",
                "mentions": [],
                "reactions": [],
                "attachments": [],
                "cards": [],
            }
        ]

    monkeypatch.setattr(client, "_navigate_web_space", _fake_nav)
    monkeypatch.setattr(client, "_extract_web_messages", _fake_extract)

    res = client.fast_probe_spaces(
        account="acct_a",
        hot_spaces=["spaces/HOTROOM"],
        snapshot_path=snap_path,
    )
    assert res["status"] == "ok"
    assert res["any_changed"] is True
    assert res["new_activity"] is True
    # Dormant room NEVER navigated; Hot room navigated first but skipped extraction (hash unchanged)!
    assert navigated == ["spaces/HOTROOM", "spaces/UNREADR"]
    assert res["skipped_spaces"] == ["spaces/DORMANT"]
    assert extracted == ["spaces/UNREADR"]
    assert res["changed_spaces"] == ["spaces/UNREADR"]
    # Vault received the new message from the unread room
    stored = vault.get_messages("spaces/UNREADR", account="acct_a")
    assert len(stored["messages"]) == 1
    assert stored["messages"][0]["text"] == "Ping!"


def test_web_fast_probe_preserves_prior_snapshot_on_unready_dom(tmp_path: Path, monkeypatch) -> None:
    state_dir, _vault_dir, _policy, store, vault, client, _watch = _build_env(tmp_path)
    store.upsert_account(
        AccountProfile(
            alias="acct_b",
            mode="web",
            email="alice@example.com",
            extra={"auth_source": "isolated_profile"},
        )
    )
    sp = {"space_id": "spaces/ROOM1", "web_group_id": "space/ROOM1", "display_name": "Room 1", "space_type": "SPACE"}
    vault.upsert_space("acct_b", sp, account_email="alice@example.com")
    snap_path = state_dir / "fast_probe_snapshots_acct_b.json"
    fast_probe.save_probe_snapshots(snap_path, {"spaces/ROOM1": {"name": "Room 1", "hash": "keep_me_hash"}})

    class _StalePage:
        url = "https://chat.google.com/u/0/app/chat/ROOM1"

        def evaluate(self, js: str, arg: Any = None):
            if "matchedUnread" in js:
                return {"curUrl": self.url, "sidebarVisible": True, "matchedUnread": [], "unmappedUnread": [], "unreadBadges": []}
            if "const dg = String" in js:
                return {"ready": False, "title": "Stale", "url": self.url, "unread_badges": [], "tail": ""}
            return ""

    monkeypatch.setattr(client, "_run_web_page", lambda _p, cb, **_kw: cb(object(), _StalePage(), "twin_bridge"))
    monkeypatch.setattr(client, "_ensure_chat_loaded", lambda *_a, **_kw: None)
    monkeypatch.setattr(client, "_collect_web_spaces_for_account", lambda *_a, **_kw: [sp])
    monkeypatch.setattr(client, "_navigate_web_space", lambda *_a, **_kw: None)
    monkeypatch.setattr(client, "_persist_context_cookies", lambda *_a, **_kw: None)

    res = client.fast_probe_spaces(account="acct_b", hot_spaces=["spaces/ROOM1"], snapshot_path=snap_path)
    assert res["any_changed"] is False
    saved = fast_probe.load_probe_snapshots(snap_path)
    assert saved["spaces/ROOM1"]["hash"] == "keep_me_hash"
    assert saved["spaces/ROOM1"]["stale"] is True


def test_emissary_cadence_registration_and_auto_star_lifecycle(tmp_path: Path, monkeypatch) -> None:
    _state_dir, _vault_dir, _policy, _store, _vault, _client, watch = _build_env(tmp_path)

    reg_calls: list[dict[str, Any]] = []
    star_calls: list[tuple[str, bool]] = []

    def _fake_register(**kwargs):
        reg_calls.append(kwargs)
        return {
            "registered": True,
            "emissary_online": True,
            "emancipated_agent": True,
            "polling_allowed": True,
        }

    def _fake_star(cid=None, *, starred=True, **_kw):
        star_calls.append((str(cid or ""), bool(starred)))
        if starred:
            return {"status": "starred", "conversation_id": str(cid or "conv-1"), "was_already_starred": False, "changed": True}
        return {"status": "unstarred", "conversation_id": str(cid or "conv-1"), "changed": True}

    monkeypatch.setattr(fast_probe, "register_emissary_cadence_channel", _fake_register)
    monkeypatch.setattr(watcher_mod, "maybe_star_conversation", _fake_star)

    r1 = watch.add_rule(
        name="Watch Alpha",
        actions=[{"type": "sync"}],
        account="acct_a",
        space="spaces/ALPHA",
        cadence=True,
        auto_star=True,
        conversation_id="conv-abc",
    )
    assert r1["hotSpace"] is True
    assert r1["cadence"]["registered"] is True
    assert r1["cadence"]["channel"] == "chat"
    assert reg_calls[0]["probe_command"][-2:] == ["--hot-space", "spaces/ALPHA"]
    assert r1["autoStar"]["autoStarred"] is True
    assert star_calls == [("conv-abc", True)]

    # Second rule sharing the same conversation_id prevents premature unstar when r1 is deleted
    r2 = watch.add_rule(
        name="Watch Beta",
        actions=[{"type": "sync"}],
        account="acct_a",
        space="spaces/BETA",
        auto_star=True,
        conversation_id="conv-abc",
    )
    assert watch.hot_spaces(account="acct_a") == ["spaces/ALPHA", "spaces/BETA"]

    del1 = watch.delete_rule(r1["id"])
    assert "auto_unstar" not in del1  # r2 still active on conv-abc!

    # Disabling r2 unstars conv-abc since it is the last enabled rule owning the auto-star
    watch.toggle_rule(r2["id"], False)
    assert star_calls[-1] == ("conv-abc", False)

    # Re-enabling r2 re-stars conv-abc
    watch.toggle_rule(r2["id"], True)
    assert star_calls[-1] == ("conv-abc", True)

    # Rule created on an ALREADY-starred conversation never unstars it on delete
    def _fake_already_starred(cid=None, *, starred=True, **_kw):
        star_calls.append((str(cid or ""), bool(starred)))
        return {"status": "starred", "conversation_id": str(cid or ""), "was_already_starred": True, "changed": False}

    monkeypatch.setattr(watcher_mod, "maybe_star_conversation", _fake_already_starred)
    r3 = watch.add_rule(
        name="Watch Existing Star",
        actions=[{"type": "sync"}],
        auto_star=True,
        conversation_id="conv-keep-star",
    )
    del3 = watch.delete_rule(r3["id"])
    assert "auto_unstar" not in del3


def test_cli_watch_probe_and_mcp_tool_signatures() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["watch", "probe", "--account", "acct_a", "--hot-space", "spaces/ONE", "--all"])
    assert args.cmd == "watch"
    assert args.w_cmd == "probe"
    assert args.account == "acct_a"
    assert args.hot_spaces == ["spaces/ONE"]
    assert args.force_all is True

    args_ro = parser.parse_args(["watch", "run-once", "--fast-probe", "--hot-space", "spaces/TWO"])
    assert args_ro.fast_probe is True
    assert args_ro.hot_spaces == ["spaces/TWO"]

    import inspect

    sig_rules = inspect.signature(server.manage_watch_rules)
    assert "cadence" in sig_rules.parameters
    assert "auto_star" in sig_rules.parameters
    assert "conversation_id" in sig_rules.parameters
    sig_watch = inspect.signature(server.manage_chat_watcher)
    assert "fast_probe" in sig_watch.parameters
    assert "hot_spaces" in sig_watch.parameters
    assert "force_all" in sig_watch.parameters
