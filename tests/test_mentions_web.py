"""Unit tests for v0.3.8 native Google Chat Web interactive @mention chips."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from gchat_mcp import auth, mentions_web, policy, reactions_web, vault  # noqa: E402
from gchat_mcp.client import GoogleChatClient  # noqa: E402

SAMPLE_MEMBERS = [
    {"email": "Everyone in this space", "name": "all", "announcement": "all, Everyone in this space", "text": "all Everyone in this space"},
    {"email": "rowan@example.com", "name": "JZ's Rowan", "announcement": "JZ's Rowan, rowan@example.com", "text": "JZ's Rowan rowan@example.com"},
    {"email": "kestrel@example.com", "name": "Roshi's Kestrel", "announcement": "Roshi's Kestrel, kestrel@example.com", "text": "Roshi's Kestrel kestrel@example.com"},
    {"email": "FlashEvangelist@gmail.com", "name": "__", "announcement": "__, FlashEvangelist@gmail.com", "text": "__ FlashEvangelist@gmail.com"},
]


def test_extract_candidate_mentions_ignores_emails_and_code_spans() -> None:
    msg = (
        "Email roshiskit@gmail.com or skip `@Rowan` and ```@Kestrel```.\n"
        "Ping @Rowan, @[Roshi's Kestrel] and @Roshi!"
    )
    cands = mentions_web.extract_candidate_mentions(msg)
    queries = [c["query"] for c in cands]
    assert "Rowan" in queries
    assert "Roshi's Kestrel" in queries
    assert "Roshi" in queries
    assert all("gmail.com" not in q for q in queries)
    assert len(cands) == 3


def test_resolve_mention_segments_longest_prefix_aliases_and_non_members(tmp_path: Path) -> None:
    (tmp_path / "mention_aliases.json").write_text('{"roshi": ["flashevangelist@gmail.com"]}', encoding="utf-8")
    aliases = mentions_web.load_mention_aliases(state_dir=tmp_path)
    msg = "Hey @Roshi and @JZ's Rowan! Check `@PreCrisis` or @PreCrisis and @Rowan's idea, plus @Roshi's Kestrel."
    segs, mentions = mentions_web.resolve_mention_segments(msg, SAMPLE_MEMBERS, aliases=aliases)

    emails = [m["email"] for m in mentions]
    assert emails == [
        "FlashEvangelist@gmail.com",
        "rowan@example.com",
        "rowan@example.com",
        "kestrel@example.com",
    ]
    # Plain non-member @PreCrisis stays coalesced in plain text
    plain_joined = "".join(s["text"] for s in segs if s["kind"] == "text")
    assert "@PreCrisis" in plain_joined
    assert "'s idea" in plain_joined
    assert [s["raw"] for s in segs if s["kind"] == "mention"] == [
        "@Roshi",
        "@JZ's Rowan",
        "@Rowan",
        "@Roshi's Kestrel",
    ]


def test_default_mention_aliases_contains_zero_pii() -> None:
    assert set(mentions_web.DEFAULT_MENTION_ALIASES.keys()) == {"all", "everyone"}


def test_multiword_mention_probes_full_target_instead_of_truncating_to_kit(tmp_path: Path) -> None:
    kit_member = {"email": "kit@example.com", "name": "Roshi's Kit", "announcement": "Roshi's Kit, kit@example.com", "text": "Roshi's Kit kit@example.com"}
    kestrel_member = {"email": "kestrel@example.com", "name": "Roshi's Kestrel", "announcement": "Roshi's Kestrel, kestrel@example.com", "text": "Roshi's Kestrel kestrel@example.com"}
    state: dict[str, Any] = {"popup_open": False, "chips": 0, "buf": "", "filter": ""}

    class _FakeCDPClient:
        def dispatch(self, action: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            method = params.get("method")
            p = params.get("params") or {}
            if method == "Input.dispatchKeyEvent" and p.get("type") == "char" and p.get("text") == "@":
                state["popup_open"] = True
                state["filter"] = ""
                state["buf"] += "@"
            elif method == "Input.insertText":
                txt = str(p.get("text") or "")
                state["buf"] += txt
                if state["popup_open"]:
                    state["filter"] += txt
            elif method == "Input.dispatchMouseEvent" and p.get("type") == "mouseReleased" and state["popup_open"] and p["y"] == 280:
                state["chips"] += 1
                state["popup_open"] = False
            return {"result": {}}

    class _FakePage:
        url = "https://chat.google.com/u/0/app/chat/AAQArJOD54w"
        tab_id = 78

        def __init__(self) -> None:
            self.client = _FakeCDPClient()
            self.keyboard = mock.MagicMock()

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "location.href" in script and "selectAll" in script:
                state["buf"] = ""
                state["popup_open"] = False
                state["filter"] = ""
                return {"ok": True, "x": 320, "y": 500}
            if 'aria-label="Search menu"' in script and "members:" in script:
                if "kestrel" in state["filter"].lower():
                    return {"open": state["popup_open"], "members": [kestrel_member]}
                return {"open": state["popup_open"], "members": [kit_member]}
            if "scrollIntoView" in script and isinstance(arg, dict):
                return {"x": 420, "y": 280, "email": arg.get("email", "")}
            if "querySelectorAll('span.fWwrkf" in script:
                return {"count": state["chips"], "len": len(state["buf"])}
            return None

    res = mentions_web.compose_message_with_native_mentions(
        _FakePage(),
        "Hey @Roshi's Kit and @Roshi's Kestrel!",
        slug="AAQArJOD54w",
        state_dir=tmp_path,
    )
    assert res["used_native_mentions"] is True
    assert [m["email"] for m in res["mentions"]] == ["kit@example.com", "kestrel@example.com"]


def test_resolve_mention_segments_requires_explicit_all_or_everyone() -> None:
    _segs1, m1 = mentions_web.resolve_mention_segments("Nothing for @nobody here", SAMPLE_MEMBERS)
    assert m1 == []
    _segs2, m2 = mentions_web.resolve_mention_segments("Heads up @all!", SAMPLE_MEMBERS)
    assert len(m2) == 1
    assert m2[0]["email"] == "Everyone in this space"


def test_compose_message_with_native_mentions_inserts_chips_and_shifts_newlines() -> None:
    events: list[tuple[str, Any]] = []
    state = {"popup_open": False, "chips": 0, "buf": ""}

    class _FakeCDPClient:
        def dispatch(self, action: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert action == "cdp.command"
            method = params.get("method")
            p = params.get("params") or {}
            if method == "Page.bringToFront":
                events.append(("front", None))
            elif method == "Input.dispatchMouseEvent":
                if p.get("type") == "mouseReleased":
                    events.append(("click", (p["x"], p["y"])))
                    if state["popup_open"] and p["y"] == 280:
                        state["chips"] += 1
                        state["popup_open"] = False
                        state["buf"] = state["buf"].rstrip("@") + "[CHIP]"
            elif method == "Input.dispatchKeyEvent":
                if p.get("type") == "char" and p.get("text") == "@":
                    events.append(("at", None))
                    state["popup_open"] = True
                    state["buf"] += "@"
                elif p.get("type") == "rawKeyDown" and p.get("key") == "Enter":
                    events.append(("shift_enter", p.get("modifiers")))
                    state["buf"] += "\n"
            elif method == "Input.insertText":
                events.append(("insert", p["text"]))
                state["buf"] += p["text"]
            return {"result": {}}

    class _FakePage:
        url = "https://chat.google.com/u/0/app/chat/AAQAQYEuMFM"
        tab_id = 88

        def __init__(self) -> None:
            self.client = _FakeCDPClient()
            self.keyboard = mock.MagicMock()

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "location.href" in script and "selectAll" in script:
                state["buf"] = ""
                state["chips"] = 0
                state["popup_open"] = False
                return {"ok": True, "x": 320, "y": 500}
            if 'aria-label="Search menu"' in script and "members:" in script:
                return {"open": state["popup_open"], "members": SAMPLE_MEMBERS}
            if "scrollIntoView" in script and isinstance(arg, dict):
                return {"x": 420, "y": 280, "email": arg.get("email", "")}
            if "querySelectorAll('span.fWwrkf" in script:
                return {"count": state["chips"], "len": len(state["buf"])}
            return None

    page = _FakePage()
    res = mentions_web.compose_message_with_native_mentions(
        page,
        "Hi @Rowan and @Kestrel!\nLine 2 here.",
        slug="AAQAQYEuMFM",
    )

    assert res["used_native_mentions"] is True
    assert res["chip_count"] == 2
    assert [m["email"] for m in res["mentions"]] == ["rowan@example.com", "kestrel@example.com"]
    assert ("shift_enter", 8) in events
    # Leading ordinary space after each chip was trimmed so there are no double spaces
    assert ("insert", "and ") in events
    assert ("insert", "Line 2 here.") in events


def test_web_send_message_once_populates_mentions_when_native_used(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)

    prof = store.upsert_account(
        auth.AccountProfile(
            alias="kit_web",
            mode="web",
            email="roshiskit@gmail.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    chat_vault.upsert_space(
        "kit_web",
        {
            "space_id": "spaces/AAQAQYEuMFM",
            "display_name": "Family",
            "space_type": "SPACE",
            "web_group_id": "space/AAQAQYEuMFM",
        },
        account_email="roshiskit@gmail.com",
    )

    class _MockPage:
        url = "https://chat.google.com/u/0/app/chat/AAQAQYEuMFM"
        tab_id = 91
        _debugger_attached = False

        def __init__(self) -> None:
            self.client = mock.MagicMock()
            self.keyboard = mock.MagicMock()
            self.sent = False

        def locator(self, _sel: str) -> Any:
            m = mock.MagicMock()
            m.first.count.return_value = 0
            return m

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, _arg: Any = None) -> Any:
            if "maxTail" in script:
                msgs = (
                    [{"id": "srv_mention_1", "text": "Hi @JZ's Rowan!", "has_error": False, "has_retry": False, "pending": False}]
                    if self.sent
                    else []
                )
                return {"checked": True, "wrong_space": False, "alert_error": False, "total_count": len(msgs), "messages": msgs}
            if "location.href" in script and "ClipboardEvent" not in script:
                return self.url
            if "Send message" in script:
                self.sent = True
                return {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}
            if "cleared" in script:
                return {"found": True, "cleared": True, "len": 0}
            return None

    fake_page = _MockPage()
    fake_ctx = mock.MagicMock()
    fake_ctx.cookies.return_value = [{"name": "SAPISID", "value": "tok", "domain": ".google.com", "path": "/"}]
    mock_bridge = mock.MagicMock()
    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, fake_page, "twin_bridge")

    client = GoogleChatClient(
        store=store,
        policy=pol,
        vault=chat_vault,
        cdp_bridge=mock_bridge,
        allow_daemon_proxy=False,
    )

    fake_compose = {
        "used_native_mentions": True,
        "len": 20,
        "chip_count": 1,
        "mentions": [{"raw": "@Rowan", "display_name": "JZ's Rowan", "email": "rowan@example.com"}],
    }
    with mock.patch("gchat_mcp.client.compose_message_with_native_mentions", return_value=fake_compose):
        out = client._web_send_message_once(prof, "spaces/AAQAQYEuMFM", "Hi @Rowan!")

    assert out["status"] == "sent_via_web"
    assert out["send_method"] == "native_mentions"
    assert out["message"]["mentions"] == fake_compose["mentions"]


def test_strip_mention_brackets_preserves_code_spans() -> None:
    src = "Hey @[E] and @[E's Lanternweft]! Leave `@[Raw]` and ```@[Block]``` alone."
    cleaned = mentions_web.strip_mention_brackets(src)
    assert cleaned == "Hey @E and @E's Lanternweft! Leave `@[Raw]` and ```@[Block]``` alone."


def test_compose_message_filtered_probe_finds_truncated_member() -> None:
    state: dict[str, Any] = {"popup_open": False, "chips": 0, "buf": "", "filter": ""}
    hidden_member = {"email": "erich@example.com", "name": "E", "announcement": "E, erich@example.com", "text": "E erich@example.com"}

    class _FakeCDPClient:
        def dispatch(self, action: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert action == "cdp.command"
            method = params.get("method")
            p = params.get("params") or {}
            if method == "Input.dispatchKeyEvent" and p.get("type") == "char" and p.get("text") == "@":
                state["popup_open"] = True
                state["filter"] = ""
                state["buf"] += "@"
            elif method == "Input.insertText":
                txt = str(p.get("text") or "")
                state["buf"] += txt
                if state["popup_open"]:
                    state["filter"] += txt
            elif method == "Input.dispatchMouseEvent" and p.get("type") == "mouseReleased" and state["popup_open"] and p["y"] == 280:
                state["chips"] += 1
                state["popup_open"] = False
            return {"result": {}}

    class _FakePage:
        url = "https://chat.google.com/u/0/app/chat/AAQArJOD54w"
        tab_id = 77

        def __init__(self) -> None:
            self.client = _FakeCDPClient()
            self.keyboard = mock.MagicMock()

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "location.href" in script and "selectAll" in script:
                state["buf"] = ""
                state["popup_open"] = False
                state["filter"] = ""
                return {"ok": True, "x": 320, "y": 500}
            if 'aria-label="Search menu"' in script and "members:" in script:
                if state["filter"].lower().startswith("e"):
                    return {"open": state["popup_open"], "members": [hidden_member]}
                # Unfiltered popup excludes E cleanly
                return {"open": state["popup_open"], "members": SAMPLE_MEMBERS[:2]}
            if "scrollIntoView" in script and isinstance(arg, dict):
                return {"x": 420, "y": 280, "email": arg.get("email", "")}
            if "querySelectorAll('span.fWwrkf" in script:
                return {"count": state["chips"], "len": len(state["buf"])}
            return None

    res = mentions_web.compose_message_with_native_mentions(
        _FakePage(),
        "Hey @E, check this!",
        slug="AAQArJOD54w",
    )
    assert res["used_native_mentions"] is True
    assert res["chip_count"] == 1
    assert res["mentions"][0]["email"] == "erich@example.com"


def test_clipboard_paste_fallback_strips_accidental_mention_brackets(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="kit_web",
            mode="web",
            email="roshiskit@gmail.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    chat_vault.upsert_space("kit_web", {"space_id": "spaces/AAQArJOD54w", "display_name": "TWiN", "space_type": "SPACE", "web_group_id": "space/AAQArJOD54w"})

    pasted_args: list[Any] = []

    class _MockPage:
        url = "https://chat.google.com/u/0/app/chat/AAQArJOD54w"
        tab_id = 92
        _debugger_attached = False

        def __init__(self) -> None:
            self.client = mock.MagicMock()
            self.keyboard = mock.MagicMock()
            self.last_text = ""
            self.sent = False

        def locator(self, _sel: str) -> Any:
            m = mock.MagicMock()
            m.first.count.return_value = 0
            return m

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "maxTail" in script:
                msgs = (
                    [{"id": "srv_strip_1", "text": self.last_text, "has_error": False, "has_retry": False, "pending": False}]
                    if self.sent
                    else []
                )
                return {"checked": True, "wrong_space": False, "alert_error": False, "total_count": len(msgs), "messages": msgs}
            if "ClipboardEvent" in script:
                pasted_args.append(arg)
                self.last_text = str((arg or {}).get("text") or "")
                return {"ok": True, "len": len(self.last_text)}
            if "location.href" in script:
                return self.url
            if "Send message" in script:
                self.sent = True
                return {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}
            if "cleared" in script:
                return {"found": True, "cleared": True, "len": 0}
            return None

    fake_ctx = mock.MagicMock()
    fake_ctx.cookies.return_value = [{"name": "SAPISID", "value": "tok", "domain": ".google.com", "path": "/"}]
    mock_bridge = mock.MagicMock()
    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, _MockPage(), "twin_bridge")
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, cdp_bridge=mock_bridge, allow_daemon_proxy=False)

    with mock.patch("gchat_mcp.client.compose_message_with_native_mentions", return_value={"used_native_mentions": False, "mentions": []}):
        out = client._web_send_message_once(prof, "spaces/AAQArJOD54w", "Hi @[E] and @[Roshi]!")

    assert out["send_method"] == "clipboard_paste"
    assert pasted_args and pasted_args[0]["text"] == "Hi @E and @Roshi!"


def test_normalize_web_markdown_bold_converts_bold_and_preserves_code_lists_math_urls() -> None:
    fn = mentions_web.normalize_web_markdown_bold

    # Basic & multiple bold phrases on one line
    assert fn("**bold**") == "*bold*"
    assert fn("**First** and **Second**, plus **Third**!") == "*First* and *Second*, plus *Third*!"
    assert fn("***Important***") == "*_Important_*"
    assert fn("__Dunder bold__ and _italic_") == "*Dunder bold* and _italic_"

    # Multi-line with bullet lists, math, code spans, and fenced blocks
    msg = (
        "**Release Summary**\n"
        "* plain bullet item\n"
        "* **Bold bullet**: ready\n"
        "- **Second**: math 2 * 3 * 4 and spaced 2 ** 3 ** 4\n"
        "Keep `**inline**` and ``**double**`` plus **Run `pytest` now** and **Keep `**inner**` safe**.\n"
        "```python\n"
        "val = '**fenced**'\n"
        "```\n"
        "Check __init__.py, my__var__name, ****, ** **, https://example.com/a__b__c, "
        "https://example.com/__foo__, and **https://example.com/__foo__**."
    )
    expected = (
        "*Release Summary*\n"
        "* plain bullet item\n"
        "* *Bold bullet*: ready\n"
        "- *Second*: math 2 * 3 * 4 and spaced 2 ** 3 ** 4\n"
        "Keep `**inline**` and ``**double**`` plus *Run `pytest` now* and *Keep `**inner**` safe*.\n"
        "```python\n"
        "val = '**fenced**'\n"
        "```\n"
        "Check __init__.py, my__var__name, ****, ** **, https://example.com/a__b__c, "
        "https://example.com/__foo__, and *https://example.com/__foo__*."
    )
    normalized = fn(msg)
    assert normalized == expected
    # Must be strictly idempotent
    assert fn(normalized) == normalized

    # Parenthesized, angle-bracketed, Markdown-link, and balanced-paren URLs must never be mangled
    assert fn("(see https://example.com/__foo__)") == "(see https://example.com/__foo__)"
    assert fn("(see https://example.com/**foo**)") == "(see https://example.com/**foo**)"
    assert fn("<https://example.com/__foo__>") == "<https://example.com/__foo__>"
    assert fn("[click](https://example.com/__foo__)") == "[click](https://example.com/__foo__)"
    assert fn("https://en.wikipedia.org/wiki/Foo_(bar)/__baz__") == "https://en.wikipedia.org/wiki/Foo_(bar)/__baz__"
    assert fn("https://example.com/a?x=(1)&y=__2__") == "https://example.com/a?x=(1)&y=__2__"
    assert fn("(**https://example.com/__foo__**)") == "(*https://example.com/__foo__*)"
    assert fn("__foo__bar__") == "__foo__bar__"


def test_extract_candidate_mentions_handles_mention_inside_bold() -> None:
    msg = mentions_web.normalize_web_markdown_bold("**Hey @Rowan** please check **@Kestrel**!")
    assert msg == "*Hey @Rowan* please check *@Kestrel*!"
    segs, mentions = mentions_web.resolve_mention_segments(msg, SAMPLE_MEMBERS)
    assert [m["email"] for m in mentions] == ["rowan@example.com", "kestrel@example.com"]
    assert "".join(s["text"] for s in segs if s["kind"] == "text") == "*Hey * please check **!"


def test_web_send_message_and_dry_run_normalize_markdown_bold(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="kit_web",
            mode="web",
            email="roshiskit@gmail.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    chat_vault.upsert_space(
        "kit_web",
        {"space_id": "spaces/AAQArJOD54w", "display_name": "TWiN", "space_type": "SPACE", "web_group_id": "space/AAQArJOD54w"},
    )

    pasted_args: list[Any] = []

    class _MockPage:
        url = "https://chat.google.com/u/0/app/chat/AAQArJOD54w"
        tab_id = 93
        _debugger_attached = False

        def __init__(self) -> None:
            self.client = mock.MagicMock()
            self.keyboard = mock.MagicMock()
            self.last_text = ""
            self.sent = False

        def locator(self, _sel: str) -> Any:
            m = mock.MagicMock()
            m.first.count.return_value = 0
            return m

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "maxTail" in script:
                msgs = (
                    [{"id": "srv_strip_1", "text": self.last_text, "has_error": False, "has_retry": False, "pending": False}]
                    if self.sent
                    else []
                )
                return {"checked": True, "wrong_space": False, "alert_error": False, "total_count": len(msgs), "messages": msgs}
            if "ClipboardEvent" in script:
                pasted_args.append(arg)
                self.last_text = str((arg or {}).get("text") or "")
                return {"ok": True, "len": len(self.last_text)}
            if "location.href" in script:
                return self.url
            if "Send message" in script:
                self.sent = True
                return {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}
            if "cleared" in script:
                return {"found": True, "cleared": True, "len": 0}
            return None

    fake_ctx = mock.MagicMock()
    fake_ctx.cookies.return_value = [{"name": "SAPISID", "value": "tok", "domain": ".google.com", "path": "/"}]
    mock_bridge = mock.MagicMock()
    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, _MockPage(), "twin_bridge")
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, cdp_bridge=mock_bridge, allow_daemon_proxy=False)

    src = "**Status:** Good\n* **Item** and `**keep**`\n```\n**block**\n```"
    expected = "*Status:* Good\n* *Item* and `**keep**`\n```\n**block**\n```"

    preview = client.send_message("spaces/AAQArJOD54w", src, account="kit_web", dry_run=True)
    assert preview["dry_run"] is True
    assert preview["payload"]["text"] == expected

    out = client._web_send_message_once(prof, "spaces/AAQArJOD54w", src)
    assert out["send_method"] == "clipboard_paste"
    assert pasted_args and pasted_args[0]["text"] == expected
    assert out["message"]["text"] == expected


def test_cdp_bring_tab_to_front_gated_by_default_and_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", raising=False)

    cdp_calls: list[tuple[str, dict[str, Any]]] = []

    class _FakeClient:
        def dispatch(self, action: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            cdp_calls.append((action, dict(params)))
            return {"result": {}}

    class _FakePage:
        tab_id = 404

        def __init__(self) -> None:
            self.client = _FakeClient()

    page = _FakePage()

    # Default: neither mentions_web nor reactions_web steals focus via Page.bringToFront
    assert mentions_web._bring_tab_to_front(page) is False
    assert reactions_web._bring_tab_to_front_if_cdp(page) is False
    assert cdp_calls == []

    # Explicit opt-in parameter dispatches Page.bringToFront
    assert mentions_web._bring_tab_to_front(page, allow_focus=True) is True
    assert reactions_web._bring_tab_to_front_if_cdp(page, allow_focus=True) is True
    assert [p.get("method") for _a, p in cdp_calls] == ["Page.bringToFront", "Page.bringToFront"]

    # Env var opt-in ROSHI_GCHAT_ALLOW_FOCUS_STEAL=1 dispatches Page.bringToFront
    cdp_calls.clear()
    monkeypatch.setenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", "1")
    assert mentions_web._bring_tab_to_front(page) is True
    assert reactions_web._bring_tab_to_front_if_cdp(page) is True
    assert len(cdp_calls) == 2
    assert all(a == "cdp.command" and p.get("method") == "Page.bringToFront" and p.get("tabId") == 404 for a, p in cdp_calls)


def test_compose_mentions_and_add_reaction_do_not_steal_focus_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", raising=False)
    front_calls: list[str] = []
    state = {"popup_open": False, "chips": 0, "buf": ""}

    class _FakeCDPClient:
        def dispatch(self, action: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            method = params.get("method")
            p = params.get("params") or {}
            if method == "Page.bringToFront":
                front_calls.append("Page.bringToFront")
            elif method == "Runtime.evaluate":
                expr = str(p.get("expression") or "")
                if "already_reacted" in expr:
                    return {
                        "result": {
                            "result": {
                                "type": "object",
                                "value": {
                                    "found": True,
                                    "action": "already_reacted",
                                    "matchedBy": "text_match",
                                    "emoji": "👍",
                                    "reactions": [],
                                },
                            }
                        }
                    }
            elif method == "Input.dispatchMouseEvent" and p.get("type") == "mouseReleased":
                if state["popup_open"] and p["y"] == 280:
                    state["chips"] += 1
                    state["popup_open"] = False
            elif method == "Input.dispatchKeyEvent" and p.get("type") == "char" and p.get("text") == "@":
                state["popup_open"] = True
            return {"result": {}}

    class _FakePage:
        url = "https://chat.google.com/u/0/app/chat/AAQAQYEuMFM"
        tab_id = 505

        def __init__(self) -> None:
            self.client = _FakeCDPClient()
            self.keyboard = mock.MagicMock()

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            s = str(script)
            if "location.href" in s and "selectAll" in s:
                return {"ok": True, "x": 320, "y": 500}
            if 'aria-label="Search menu"' in s and "members:" in s:
                return {"open": state["popup_open"], "members": SAMPLE_MEMBERS}
            if "scrollIntoView" in s and isinstance(arg, dict):
                return {"x": 420, "y": 280, "email": arg.get("email", "")}
            if "querySelectorAll('span.fWwrkf" in s:
                return {"count": state["chips"], "len": 10}
            if "action: 'already_reacted'" in s:
                return {"found": True, "action": "already_reacted", "matchedBy": "text_match", "emoji": "👍", "reactions": []}
            return None

    page = _FakePage()
    res_m = mentions_web.compose_message_with_native_mentions(page, "Hi @Rowan!", slug="AAQAQYEuMFM")
    assert res_m["used_native_mentions"] is True
    res_r = reactions_web.add_reaction_on_page(page, "👍", text_match="hello")
    assert res_r["status"] == "already_reacted"
    assert front_calls == []

    # Opt-in via ROSHI_GCHAT_ALLOW_FOCUS_STEAL=1 restores Page.bringToFront in both flows
    monkeypatch.setenv("ROSHI_GCHAT_ALLOW_FOCUS_STEAL", "1")
    state["chips"] = 0
    res_m2 = mentions_web.compose_message_with_native_mentions(page, "Hi @Rowan!", slug="AAQAQYEuMFM")
    assert res_m2["used_native_mentions"] is True
    res_r2 = reactions_web.add_reaction_on_page(page, "👍", text_match="hello")
    assert res_r2["status"] == "already_reacted"
    assert len(front_calls) == 2
