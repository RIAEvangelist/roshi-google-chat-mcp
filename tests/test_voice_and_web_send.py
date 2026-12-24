"""Unit tests for v0.3.5 live Google Chat web breakthroughs:
1. Native inline voice message sending (chunked b64, ffmpeg cap protection, 1ms gUM prime,
   microphone_permission_required structured errors, dry_run safety, Roshi Speech auto-TTS).
2. Wiz compose-box ClipboardEvent('paste') send, space_id URL guard, Send button click & clear verification.
3. Untranscribed incoming voice message silent muted capture & authenticated cookie download.
4. Multi-profile `@`-email `account_hint` resolution & TWiN's Bridge session non-collision.
5. CLI & MCP tool surface parity (`send-voice`, `download-voice`, `send --voice`).
"""

from __future__ import annotations

import base64
import io
import json
import sys
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from gchat_mcp import auth, cli, policy, twin_bridge_client, vault, voice_web  # noqa: E402
from gchat_mcp.client import GoogleChatClient  # noqa: E402


def _make_env(tmp_path: Path) -> tuple[auth.AccountStore, policy.PrivacyPolicy, vault.ChatVault]:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)
    return store, pol, chat_vault


# ----------------------------------------------------------------------
# 1. Payload Cap Protection (Chunking + Optional ffmpeg Compression)
# ----------------------------------------------------------------------


def test_prepare_voice_audio_payload_single_and_chunked(tmp_path: Path) -> None:
    small_file = tmp_path / "small.mp3"
    small_bytes = b"ID3" + (b"\x00\x01\x02\x03" * 200)
    small_file.write_bytes(small_bytes)

    prep_small = voice_web.prepare_voice_audio_payload(
        small_file,
        max_single_b64_bytes=650_000,
        allow_ffmpeg_compress=False,
    )
    assert prep_small["chunk_count"] == 1
    assert prep_small["compressed"] is False
    assert base64.b64decode(prep_small["chunks"][0]) == small_bytes

    # Oversized payload (> 650 KB base64) splits safely into <= 400 KB chunks (well below Chrome 1 MB cap)
    large_file = tmp_path / "long_clip.mp3"
    large_bytes = b"ID3" + (b"\x55" * 700_000)  # ~933 KB base64
    large_file.write_bytes(large_bytes)

    prep_large = voice_web.prepare_voice_audio_payload(
        large_file,
        max_single_b64_bytes=650_000,
        chunk_b64_size=400_000,
        allow_ffmpeg_compress=False,
    )
    assert prep_large["chunk_count"] >= 3
    assert all(len(c) <= 400_000 for c in prep_large["chunks"])
    reassembled = base64.b64decode("".join(prep_large["chunks"]))
    assert reassembled == large_bytes


def test_prepare_voice_audio_payload_uses_ffmpeg_when_oversized(tmp_path: Path) -> None:
    src = tmp_path / "huge.wav"
    src.write_bytes(b"RIFF" + (b"\x11" * 600_000))  # ~800 KB base64

    compressed_tmp = tmp_path / "compressed.mp3"
    compressed_tmp.write_bytes(b"ID3" + (b"\x22" * 50_000))  # ~66 KB base64

    with mock.patch.object(voice_web, "compress_audio_with_ffmpeg", return_value=compressed_tmp) as mock_ff:
        prep = voice_web.prepare_voice_audio_payload(
            src,
            max_single_b64_bytes=650_000,
            allow_ffmpeg_compress=True,
        )
        mock_ff.assert_called_once_with(src.resolve())
        assert prep["compressed"] is True
        assert prep["chunk_count"] == 1
        assert prep["payload_bytes"] == compressed_tmp.stat().st_size


# ----------------------------------------------------------------------
# 2. Voice JS Builder, 1ms gUM Prime, Mic Permission Errors & Cleanup
# ----------------------------------------------------------------------


def test_build_voice_prime_and_hook_js_contains_required_invariants() -> None:
    js_inline = voice_web.build_voice_prime_and_hook_js("AAAA_TEST_123", inline_b64="SUQz")
    assert "AAAA_TEST_123" in js_inline
    assert "location.href" in js_inline
    assert "realGum({audio: true, video: false})" in js_inline
    assert "prime.getTracks().forEach(t => t.stop())" in js_inline
    assert "createMediaStreamDestination" in js_inline
    assert "0.00001" in js_inline
    assert "Add voice message" in js_inline
    assert "microphone_permission_required" in js_inline
    # Leaves enumerateDevices intact!
    assert "enumerateDevices =" not in js_inline

    js_chunked = voice_web.build_voice_prime_and_hook_js("AAAA_TEST_123", inline_b64=None)
    assert "window.__roshiVoiceChunks" in js_chunked


def test_send_native_voice_on_page_mic_permission_error_and_restore(tmp_path: Path) -> None:
    clip = tmp_path / "clip.mp3"
    clip.write_bytes(b"ID3" + (b"\x00" * 512))

    eval_calls: list[str] = []

    class _FakeBridgePage:
        tab_id = 99
        _debugger_attached = False

        def __init__(self) -> None:
            self.client = mock.MagicMock()
            self.client.dispatch.return_value = {
                "result": {
                    "value": {
                        "ok": False,
                        "reason": "microphone_permission_required",
                        "err": "NotAllowedError: Permission denied",
                    }
                }
            }

        def evaluate(self, script: str, arg: Any = None) -> Any:
            eval_calls.append(script)
            return {"restored": True}

        def wait_for_timeout(self, _ms: float) -> None:
            pass

    page = _FakeBridgePage()
    res = voice_web.send_native_voice_on_page(
        page,
        "AAAA_TEST_123",
        clip,
        account="user_acct",
        space_id="spaces/AAAA_TEST_123",
        space_name="Test Space",
    )
    assert res["status"] == "microphone_permission_required"
    assert res["action_required"] == "grant_chrome_mic_permission_once"
    assert "https://chat.google.com" in res["error"]
    assert "Allow" in res["error"]
    # Verify CDP Runtime.evaluate was invoked with userGesture=True!
    page.client.dispatch.assert_called_once()
    call_action, call_params = page.client.dispatch.call_args[0]
    assert call_action == "cdp.command"
    assert call_params["method"] == "Runtime.evaluate"
    assert call_params["params"]["userGesture"] is True
    # Verify finally block restored getUserMedia & closed AudioContext
    assert any("window.__roshiRealGum" in s for s in eval_calls)


def test_send_native_voice_on_page_recording_disabled_dialog_returns_structured_error(tmp_path: Path) -> None:
    clip = tmp_path / "clip.mp3"
    clip.write_bytes(b"ID3" + (b"\x00" * 512))

    restored = {"called": False}

    class _FakeDisabledPage:
        tab_id = 77
        _debugger_attached = False

        def __init__(self) -> None:
            self.client = mock.MagicMock()
            self.client.dispatch.return_value = {
                "result": {"value": {"ok": True, "ctxState": "running", "duration": 2.0}}
            }

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "window.__roshiRealGum" in script:
                restored["called"] = True
                return {"restored": True}
            if "Audio Recording Dialog" in script and "Start recording" in script:
                return {
                    "hasDialog": True,
                    "clicked": False,
                    "text": "Recording disabled",
                    "recordingDisabled": True,
                }
            return None

        def wait_for_timeout(self, _ms: float) -> None:
            pass

    page = _FakeDisabledPage()
    res = voice_web.send_native_voice_on_page(
        page,
        "AAAA_TEST_123",
        clip,
        account="user_acct",
        space_id="spaces/AAAA_TEST_123",
        space_name="Test Space",
    )
    assert res["status"] == "microphone_permission_required"
    assert "Recording disabled" in res["detail"]
    assert restored["called"] is True


def test_send_native_voice_on_page_happy_path_chunked(tmp_path: Path) -> None:
    clip = tmp_path / "long_voice.mp3"
    clip.write_bytes(b"ID3" + (b"\x33" * 200_000))  # ~266 KB b64

    staged_chunks: list[str] = []
    events: list[str] = []

    class _FakeSuccessPage:
        tab_id = 101
        _debugger_attached = False

        def __init__(self) -> None:
            self.client = mock.MagicMock()
            self.client.dispatch.return_value = {
                "result": {"value": {"ok": True, "ctxState": "running", "duration": 1.2}}
            }

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "window.__roshiVoiceChunks = []" in script and "window.__roshiRealGum" not in script:
                events.append("chunks_init")
                return True
            if "window.__roshiVoiceChunks.push" in script:
                staged_chunks.append(str(arg))
                return len(staged_chunks)
            if "Start recording" in script:
                events.append("start_clicked")
                return {"hasDialog": True, "clicked": True, "text": "", "recordingDisabled": False}
            if "Stop recording|Stop|Pause|Finish" in script:
                events.append("stop_visible")
                return True
            if "createBufferSource" in script:
                events.append("played_audio")
                return {"started": True, "dur": 0.05}
            if "Stop recording|Stop|Finish|Done" in script:
                events.append("stop_clicked")
                return {"stopped": True}
            if "/^Send$/i" in script:
                events.append("send_clicked")
                return {"sent": True, "label": "Send"}
            if "window.__roshiRealGum" in script:
                events.append("restored")
                return {"restored": True}
            return None

        def wait_for_timeout(self, _ms: float) -> None:
            pass

    page = _FakeSuccessPage()
    with mock.patch.object(voice_web.time, "sleep"):
        res = voice_web.send_native_voice_on_page(
            page,
            "AAAA_TEST_123",
            clip,
            account="user_acct",
            space_id="spaces/AAAA_TEST_123",
            space_name="Test Space",
            max_single_b64_bytes=120_000,
            chunk_b64_size=100_000,
            allow_ffmpeg_compress=False,
        )

    assert res["status"] == "sent_voice_via_web"
    assert res["chunk_count"] >= 3
    assert len(staged_chunks) == res["chunk_count"]
    assert events == [
        "chunks_init",
        "start_clicked",
        "stop_visible",
        "played_audio",
        "stop_clicked",
        "send_clicked",
        "restored",
    ]


def test_eval_with_user_gesture_unwraps_twin_bridge_double_result() -> None:
    """TWiN's Bridge wraps CDP Runtime.evaluate in `{'result': {'result': {'type': 'object', 'value': ...}}}`."""
    class _FakeBridgePage:
        tab_id = 55
        _debugger_attached = False

        def __init__(self, payload: Any) -> None:
            self.client = mock.MagicMock()
            self.client.dispatch.return_value = payload

    # Double-wrapped happy path (exact live TWiN's Bridge response shape)
    p_ok = _FakeBridgePage(
        {"result": {"result": {"type": "object", "value": {"ok": True, "ctxState": "running", "duration": 10.0}}}}
    )
    out = voice_web.eval_with_user_gesture(p_ok, "(() => ({ok: true}))()")
    assert out == {"ok": True, "ctxState": "running", "duration": 10.0}

    # Double-wrapped CDP exceptionDetails raises clean RuntimeError
    p_err = _FakeBridgePage(
        {"result": {"exceptionDetails": {"text": "Uncaught", "exception": {"description": "TypeError: boom"}}}}
    )
    with pytest.raises(RuntimeError, match="TypeError: boom"):
        voice_web.eval_with_user_gesture(p_err, "(() => { throw new TypeError('boom'); })()")


def test_select_voice_download_url_prefers_captured_over_preloaded_perf() -> None:
    """When Google Chat preloads multiple DOWNLOAD_URLs in PerformanceResourceTiming, captured play() src wins."""
    clicked_url = "https://chat.google.com/api/get_attachment_url?url_type=DOWNLOAD_URL&attachment_token=NEW_022&content_type=audio%2Fmpeg"
    older_perf_url = "https://chat.google.com/api/get_attachment_url?url_type=DOWNLOAD_URL&attachment_token=OLD_010&content_type=audio%2Fmpeg"
    chosen = voice_web.select_voice_download_url(
        captured_urls=[clicked_url],
        perf_urls=[clicked_url, older_perf_url],
        audio_srcs=[],
        pre_existing_urls={clicked_url, older_perf_url},
    )
    assert chosen == clicked_url


# ----------------------------------------------------------------------
# 3. send_voice_message Safety (dry_run, Policy, Speech TTS, send_message delegation)
# ----------------------------------------------------------------------


def test_send_voice_message_dry_run_policy_and_speech_synthesis(tmp_path: Path) -> None:
    store, pol, chat_vault = _make_env(tmp_path)
    store.upsert_account(
        auth.AccountProfile(
            alias="assistant_acct",
            mode="web",
            email="assistant@example.com",
            labels=["assistant"],
            extra={"auth_source": "twin_bridge", "browser": "chrome", "chrome_profile_directory": "Profile 2"},
        ),
        make_default=True,
    )
    chat_vault.upsert_space(
        "assistant_acct",
        {"space_id": "spaces/AAAA_TEST_123", "display_name": "Team Room", "space_type": "SPACE"},
        account_email="assistant@example.com",
    )

    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)

    # 1. Default dry_run=True preview resolves friendly label -> full @-email account_hint
    preview = client.send_voice_message(
        "spaces/AAAA_TEST_123",
        text="Hello from local voice test!",
        voice_profile="studio-voice",
        account="assistant",
    )
    assert preview["dry_run"] is True
    assert preview["account"] == "assistant_acct"
    assert preview["account_hint"] == "assistant@example.com"
    assert preview["audio_source"] == "roshi_speech_tts"
    assert preview["voice_profile"] == "studio-voice"

    # 2. Privacy policy blocks ignored space
    pol.add_ignore("spaces", "spaces/AAAA_TEST_123")
    with pytest.raises(PermissionError):
        client.send_voice_message("spaces/AAAA_TEST_123", text="Blocked", account="assistant", dry_run=True)
    pol.remove_ignore("spaces", "spaces/AAAA_TEST_123", allow_when_locked=True)

    # 3. send_message(..., voice_message=True) delegates cleanly to send_voice_message
    delegated = client.send_message(
        "spaces/AAAA_TEST_123",
        "Delegated voice test",
        account="assistant",
        voice_message=True,
        voice_profile="studio-voice",
        dry_run=True,
    )
    assert delegated["dry_run"] is True
    assert delegated["audio_source"] == "roshi_speech_tts"

    # 4. dry_run=False with text calls roshi-speech-mcp /generate (chime='', play=False, mp3)
    synth_mp3 = tmp_path / "synth.mp3"
    synth_mp3.write_bytes(b"ID3" + (b"\x01" * 512))
    captured_req: dict[str, Any] = {}

    class _FakeResp:
        def __enter__(self) -> "_FakeResp":
            return self
        def __exit__(self, *_a: Any) -> None:
            pass
        def read(self) -> bytes:
            return json.dumps({
                "path": str(synth_mp3),
                "duration_seconds": 3.4,
                "size_bytes": synth_mp3.stat().st_size,
                "engine": "magpie",
            }).encode("utf-8")

    class _FakeOpener:
        def open(self, req: Any, timeout: float = 0) -> _FakeResp:
            captured_req["url"] = req.full_url
            captured_req["body"] = json.loads(req.data.decode("utf-8"))
            return _FakeResp()

    with (
        mock.patch.object(voice_web, "_loopback_opener", return_value=_FakeOpener()),
        mock.patch.object(
            client,
            "_web_send_voice_message",
            return_value={"dry_run": False, "status": "sent_voice_via_web", "space_id": "spaces/AAAA_TEST_123"},
        ) as mock_web_send,
    ):
        sent = client.send_voice_message(
            "spaces/AAAA_TEST_123",
            text="Synthesize this clip",
            voice_profile="studio-voice",
            account="assistant",
            dry_run=False,
        )
        assert sent["status"] == "sent_voice_via_web"
        assert captured_req["url"].endswith("/generate")
        assert captured_req["body"]["chime"] == ""
        assert captured_req["body"]["play"] is False
        assert captured_req["body"]["audio_format"] == "mp3"
        assert captured_req["body"]["voice_profile"] == "studio-voice"
        mock_web_send.assert_called_once()

    # 5. Live roshi-speech-mcp /generate nests path, duration_seconds, and size_bytes inside data["file"]
    nested_mp3 = tmp_path / "nested.mp3"
    nested_mp3.write_bytes(b"ID3" + (b"\x02" * 640))

    class _NestedResp:
        def __enter__(self) -> "_NestedResp":
            return self
        def __exit__(self, *_a: Any) -> None:
            pass
        def read(self) -> bytes:
            return json.dumps({
                "status": "ok",
                "engine": "kokoro",
                "file": {
                    "path": str(nested_mp3),
                    "duration_seconds": 12.8,
                    "size_bytes": nested_mp3.stat().st_size,
                },
            }).encode("utf-8")

    class _NestedOpener:
        def open(self, req: Any, timeout: float = 0) -> _NestedResp:
            return _NestedResp()

    with mock.patch.object(voice_web, "_loopback_opener", return_value=_NestedOpener()):
        synth = voice_web.synthesize_speech_for_voice_message(
            "Hello from live nested Speech JSON",
            voice_profile="kestrel",
        )
        assert synth["audio_path"] == str(nested_mp3)
        assert synth["duration_seconds"] == pytest.approx(12.8)
        assert synth["size_bytes"] == nested_mp3.stat().st_size
        assert synth["engine"] == "kokoro"
        assert synth["voice_profile"] == "kestrel"


# ----------------------------------------------------------------------
# 4. Wiz ClipboardEvent('paste') Send & space_id URL Guard
# ----------------------------------------------------------------------


def test_web_send_message_refuses_wrong_space_url_guard(tmp_path: Path) -> None:
    store, pol, chat_vault = _make_env(tmp_path)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="user_web",
            mode="web",
            email="user@example.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    chat_vault.upsert_space(
        "user_web",
        {
            "space_id": "spaces/TARGET_SPACE_99",
            "display_name": "Target Space",
            "space_type": "DIRECT_MESSAGE",
            "web_group_id": "dm/TARGET_SPACE_99",
        },
        account_email="user@example.com",
    )

    fake_page = mock.MagicMock()
    fake_page.url = "https://chat.google.com/u/0/app/chat/WRONG_OTHER_SPACE"
    fake_page.evaluate.return_value = "https://chat.google.com/u/0/app/chat/WRONG_OTHER_SPACE"
    fake_page.locator.return_value.first.count.return_value = 0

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

    with pytest.raises(RuntimeError, match="does not match target space"):
        client._web_send_message_once(prof, "spaces/TARGET_SPACE_99", "Never send to wrong room")
    # Ensure keyboard.press('Enter') was NEVER invoked!
    fake_page.keyboard.press.assert_not_called()


def test_build_clipboard_paste_js_clears_existing_draft_and_check_compose_strict() -> None:
    paste_js = voice_web.build_clipboard_paste_js()
    assert "selectNodeContents" in paste_js
    assert "execCommand('delete'" in paste_js
    assert "ClipboardEvent('paste'" in paste_js

    # Missing compose box must NEVER falsely report cleared: true
    assert "if (!box) return {found: false, cleared: false, len: -1};" in voice_web.CHECK_COMPOSE_CLEARED_JS

    class _ErrPage:
        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, _script: str, _arg: Any = None) -> Any:
            raise RuntimeError("transient eval failure")

    cleared, rem = voice_web.poll_compose_cleared(_ErrPage(), attempts=2, interval_ms=1)
    assert cleared is False
    assert rem == -1

    class _MissingBoxPage:
        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, _script: str, _arg: Any = None) -> Any:
            return {"found": False, "cleared": True, "len": 0}

    cleared2, _ = voice_web.poll_compose_cleared(_MissingBoxPage(), attempts=2, interval_ms=1)
    assert cleared2 is False


def test_web_send_message_fails_loudly_when_compose_never_clears(tmp_path: Path) -> None:
    """If compose box still holds text after all retries, never fake sent_via_web or write to vault."""
    store, pol, chat_vault = _make_env(tmp_path)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="user_web",
            mode="web",
            email="user@example.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    chat_vault.upsert_space(
        "user_web",
        {
            "space_id": "spaces/STUCK_DRAFT_1",
            "display_name": "Stuck Draft DM",
            "space_type": "DIRECT_MESSAGE",
            "web_group_id": "dm/STUCK_DRAFT_1",
        },
        account_email="user@example.com",
    )

    class _StuckPage:
        url = "https://chat.google.com/u/0/app/chat/STUCK_DRAFT_1"
        tab_id = 42
        _debugger_attached = False

        def __init__(self) -> None:
            self.client = mock.MagicMock()
            self.client.dispatch.return_value = {"result": {"result": {"value": {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}}}}
            self.keyboard = mock.MagicMock()

        def locator(self, _sel: str) -> Any:
            m = mock.MagicMock()
            m.first.count.return_value = 0
            return m

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "location.href" in script and "ClipboardEvent" not in script:
                return self.url
            if "ClipboardEvent" in script:
                return {"ok": True, "len": 42, "prevLen": 0, "url": self.url}
            if "Send message" in script:
                return {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}
            if "cleared" in script:
                return {"found": True, "cleared": False, "len": 42}
            return None

    fake_page = _StuckPage()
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

    with pytest.raises(RuntimeError, match="did not confirm delivery.*42 chars"):
        client._web_send_message_once(prof, "spaces/STUCK_DRAFT_1", "Hello stuck draft")

    # Vault must NOT contain a fabricated sent message!
    stored = chat_vault.get_messages("spaces/STUCK_DRAFT_1", account="user_web", limit=10)
    assert stored["messages"] == []


def test_web_send_message_recovers_via_trusted_cdp_retry(tmp_path: Path) -> None:
    """When initial synthetic click leaves draft unsent, trusted CDP retry clears it and confirms delivery."""
    store, pol, chat_vault = _make_env(tmp_path)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="user_web",
            mode="web",
            email="user@example.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    chat_vault.upsert_space(
        "user_web",
        {
            "space_id": "spaces/RETRY_OK_1",
            "display_name": "Retry OK DM",
            "space_type": "DIRECT_MESSAGE",
            "web_group_id": "dm/RETRY_OK_1",
        },
        account_email="user@example.com",
    )

    state = {"trusted_triggered": False}

    class _RecoveringPage:
        url = "https://chat.google.com/u/0/app/chat/RETRY_OK_1"
        tab_id = 43
        _debugger_attached = False

        def __init__(self) -> None:
            self.keyboard = mock.MagicMock()
            self.client = mock.MagicMock()

            def _dispatch(action: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                if action == "cdp.command" and params.get("method") == "Runtime.evaluate":
                    state["trusted_triggered"] = True
                    return {"result": {"result": {"value": {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}}}}
                return {"result": {}}

            self.client.dispatch.side_effect = _dispatch

        def locator(self, _sel: str) -> Any:
            m = mock.MagicMock()
            m.first.count.return_value = 0
            return m

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "maxTail" in script:
                msgs = (
                    [{"id": "srv_retry_1", "text": "Hello after retry", "has_error": False, "has_retry": False, "pending": False}]
                    if state["trusted_triggered"]
                    else []
                )
                return {"checked": True, "wrong_space": False, "alert_error": False, "total_count": len(msgs), "messages": msgs}
            if "location.href" in script and "ClipboardEvent" not in script:
                return self.url
            if "ClipboardEvent" in script:
                return {"ok": True, "len": 15, "prevLen": 0, "url": self.url}
            if "Send message" in script:
                return {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}
            if "cleared" in script:
                if state["trusted_triggered"]:
                    return {"found": True, "cleared": True, "len": 0}
                return {"found": True, "cleared": False, "len": 15}
            return None

    fake_page = _RecoveringPage()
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

    res = client._web_send_message_once(prof, "spaces/RETRY_OK_1", "Hello after retry")
    assert res["status"] == "sent_via_web"
    assert res["compose_cleared"] is True
    assert res["send_method"] == "clipboard_paste+trusted_cdp"
    stored = chat_vault.get_messages("spaces/RETRY_OK_1", account="user_web", limit=10)
    assert len(stored["messages"]) == 1
    assert stored["messages"][0]["text"] == "Hello after retry"


# ----------------------------------------------------------------------
# 5. Untranscribed Incoming Voice Message Capture & Cookie Download
# ----------------------------------------------------------------------


def test_select_voice_download_url_prefers_new_get_attachment_url() -> None:
    pre = {
        "https://chat.google.com/api/get_attachment_url?url_type=DOWNLOAD_URL&content_type=audio%2Fmpeg&id=old_clip",
    }
    captured = [
        "https://chat.google.com/api/get_attachment_url?url_type=DOWNLOAD_URL&content_type=audio%2Fmpeg&id=new_clip",
    ]
    perf = [
        "https://chat.google.com/api/get_attachment_url?url_type=DOWNLOAD_URL&content_type=audio%2Fmpeg&id=old_clip",
        "https://chat.google.com/static/ping.mp3",
    ]
    chosen = voice_web.select_voice_download_url(
        captured,
        perf,
        [],
        pre_existing_urls=pre,
    )
    assert chosen == captured[0]


def test_capture_and_download_voice_on_page_restores_hooks_and_saves_vault(tmp_path: Path) -> None:
    store, pol, chat_vault = _make_env(tmp_path)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="user_web",
            mode="web",
            email="user@example.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    chat_vault.upsert_space(
        "user_web",
        {
            "space_id": "spaces/VOICE_ROOM_1",
            "display_name": "Voice Room",
            "space_type": "DIRECT_MESSAGE",
            "web_group_id": "dm/VOICE_ROOM_1",
        },
        account_email="user@example.com",
    )

    fake_audio_bytes = b"ID3" + (b"\xAB" * 2048)
    hooks_restored = {"ok": False}

    class _FakeAudioPage:
        url = "https://chat.google.com/u/0/app/dm/VOICE_ROOM_1"

        def __init__(self) -> None:
            self.client = mock.MagicMock()
            self.client.get_cookies.return_value = [
                {"name": "SAPISID", "value": "cookie_val", "domain": ".google.com", "path": "/", "secure": True}
            ]

        def locator(self, _sel: str) -> Any:
            m = mock.MagicMock()
            m.first.count.return_value = 0
            return m

        def goto(self, _u: str, **_kw: Any) -> None:
            pass

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "location.href" in script:
                return self.url
            if "window.__roshiOrigPlay" in script and "window.__roshiOrigPlay = null" in script:
                hooks_restored["ok"] = True
                return {"restored": True}
            if "window.__roshiOrigPlay" in script:
                return {"clicked": True, "playCount": 2, "clickedIndex": 1, "prePerf": []}
            if "getEntriesByType" in script:
                return {
                    "captured": [
                        "https://chat.google.com/api/get_attachment_url?url_type=DOWNLOAD_URL&content_type=audio%2Fmpeg&id=clip42"
                    ],
                    "perf": [],
                    "audios": [],
                }
            return None

    fake_page = _FakeAudioPage()
    fake_ctx = mock.MagicMock()
    fake_ctx.cookies.return_value = [
        {"name": "SAPISID", "value": "cookie_val", "domain": ".google.com", "path": "/"}
    ]

    mock_bridge = mock.MagicMock()
    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, fake_page, "twin_bridge")

    client = GoogleChatClient(
        store=store,
        policy=pol,
        vault=chat_vault,
        cdp_bridge=mock_bridge,
        allow_daemon_proxy=False,
    )

    out_copy = tmp_path / "downloads" / "captured.mp3"
    with mock.patch.object(
        voice_web,
        "download_authenticated_audio",
        return_value=(fake_audio_bytes, "audio/mpeg", ".mp3"),
    ) as mock_dl:
        res = client.download_voice_message(
            "spaces/VOICE_ROOM_1",
            account="user_web",
            play_index=-1,
            output_path=out_copy,
        )

    assert res["status"] == "downloaded"
    assert hooks_restored["ok"] is True
    assert out_copy.is_file()
    assert out_copy.read_bytes() == fake_audio_bytes
    assert Path(res["vault_path"]).is_file()
    assert len(res["sha256"]) == 64
    mock_dl.assert_called_once()
    assert "get_attachment_url" in mock_dl.call_args[0][0]


# ----------------------------------------------------------------------
# 6. Multi-Profile `@`-Email account_hint & Non-Collision Guarantee
# ----------------------------------------------------------------------


def test_resolve_account_hint_always_prefers_full_email_from_label() -> None:
    prof = auth.AccountProfile(
        alias="work_friendly",
        mode="web",
        email="work.user@example.com",
        labels=["work", "primary"],
    )
    assert auth.resolve_account_hint(prof, fallback="work") == "work.user@example.com"
    assert GoogleChatClient._account_hint_for(prof) == "work.user@example.com"

    # Also resolves from profile.extra if profile.email was left blank
    prof_extra = auth.AccountProfile(
        alias="secondary",
        mode="web",
        email="",
        extra={"profile_email": "secondary@example.com"},
    )
    assert auth.resolve_account_hint(prof_extra, fallback="secondary") == "secondary@example.com"


def test_match_session_does_not_collide_when_different_email_is_open() -> None:
    sessions = [
        {
            "session_id": "sess_default",
            "browser": "chrome",
            "profile_directory": "Default",
            "profile_email": "default.user@example.com",
            "sse_connected": True,
            "paused": False,
        },
        {
            "session_id": "sess_alt",
            "browser": "chrome",
            "profile_directory": "Profile 2",
            "profile_email": "alt.user@example.com",
            "sse_connected": True,
            "paused": False,
        },
    ]

    # Exact @-email match picks the exact Chrome profile
    m_alt = twin_bridge_client._match_session(
        sessions,
        browser_id="chrome",
        account_hint="alt.user@example.com",
    )
    assert m_alt is not None
    assert m_alt["session_id"] == "sess_alt"

    # Unknown @-email NEVER collides with default.user@example.com's open Chrome profile!
    m_missing = twin_bridge_client._match_session(
        sessions,
        browser_id="chrome",
        account_hint="third.user@example.com",
    )
    assert m_missing is None


# ----------------------------------------------------------------------
# 7. CLI Parser Parity
# ----------------------------------------------------------------------


def test_cli_parser_voice_commands() -> None:
    parser = cli.build_parser()

    args_sv = parser.parse_args(
        ["send-voice", "spaces/AAAA_TEST_123", "--text", "Hello world", "--voice-profile", "studio", "--account", "work", "--dry-run"]
    )
    assert args_sv.cmd == "send-voice"
    assert args_sv.space == "spaces/AAAA_TEST_123"
    assert args_sv.text == "Hello world"
    assert args_sv.voice_profile == "studio"
    assert args_sv.dry_run is True

    args_dv = parser.parse_args(
        ["download-voice", "spaces/AAAA_TEST_123", "--index", "-1", "--output", "out.mp3", "--account", "work"]
    )
    assert args_dv.cmd == "download-voice"
    assert args_dv.play_index == -1
    assert args_dv.output == "out.mp3"

    args_send_voice = parser.parse_args(
        ["send", "spaces/AAAA_TEST_123", "Spoken text", "--voice", "--voice-profile", "studio", "--dry-run"]
    )
    assert args_send_voice.cmd == "send"
    assert args_send_voice.voice is True
    assert args_send_voice.voice_profile == "studio"


# ----------------------------------------------------------------------
# 8. Post-Send Live Message-List Confirmation Regression Tests
# ----------------------------------------------------------------------


def _setup_web_send_env(tmp_path: Path, space_id: str, display_name: str = "Test DM") -> tuple[auth.AccountProfile, vault.ChatVault, GoogleChatClient, Any]:
    store, pol, chat_vault = _make_env(tmp_path)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="assistant_web",
            mode="web",
            email="assistant@example.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    slug = space_id.replace("spaces/", "")
    chat_vault.upsert_space(
        prof.alias,
        {
            "space_id": space_id,
            "display_name": display_name,
            "space_type": "DIRECT_MESSAGE",
            "web_group_id": f"dm/{slug}",
        },
        account_email=prof.email,
    )
    fake_ctx = mock.MagicMock()
    fake_ctx.cookies.return_value = [{"name": "SAPISID", "value": "tok", "domain": ".google.com", "path": "/"}]
    mock_bridge = mock.MagicMock()
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, cdp_bridge=mock_bridge, allow_daemon_proxy=False)
    return prof, chat_vault, client, (fake_ctx, mock_bridge)


def test_web_send_message_fails_loudly_on_silent_drop_after_compose_clears(tmp_path: Path) -> None:
    """Reproduces silent web-send drop: compose clears (len=0), yet message never renders in DOM."""
    space_id = "spaces/SILENT_DROP_1"
    prof, chat_vault, client, (fake_ctx, mock_bridge) = _setup_web_send_env(tmp_path, space_id)

    class _SilentDropPage:
        url = f"https://chat.google.com/u/0/app/chat/{space_id.replace('spaces/', '')}"

        def __init__(self) -> None:
            self.keyboard = mock.MagicMock()

        def locator(self, _sel: str) -> Any:
            m = mock.MagicMock()
            m.first.count.return_value = 0
            return m

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "maxTail" in script:
                return {"checked": True, "wrong_space": False, "alert_error": False, "total_count": 1, "messages": [{"id": "old_1", "text": "Earlier message", "has_error": False, "has_retry": False, "pending": False}]}
            if "location.href" in script and "ClipboardEvent" not in script:
                return self.url
            if "ClipboardEvent" in script:
                return {"ok": True, "len": len((arg or {}).get("text") or ""), "url": self.url}
            if "Send message" in script:
                return {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}
            if "cleared" in script:
                return {"found": True, "cleared": True, "len": 0}
            return None

    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, _SilentDropPage(), "twin_bridge")

    with pytest.raises(RuntimeError, match="did not appear in the live message list"):
        client._web_send_message_once(prof, space_id, "Dropped silently on the wire")

    assert chat_vault.get_messages(space_id, account=prof.alias, limit=10)["messages"] == []


def test_web_send_message_does_not_false_positive_on_preexisting_identical_message(tmp_path: Path) -> None:
    """An older identical message already in the DOM must never confirm a silently dropped re-send."""
    space_id = "spaces/DUP_GUARD_1"
    prof, chat_vault, client, (fake_ctx, mock_bridge) = _setup_web_send_env(tmp_path, space_id)

    class _StaleDupPage:
        url = f"https://chat.google.com/u/0/app/chat/{space_id.replace('spaces/', '')}"

        def __init__(self) -> None:
            self.keyboard = mock.MagicMock()

        def locator(self, _sel: str) -> Any:
            m = mock.MagicMock()
            m.first.count.return_value = 0
            return m

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "maxTail" in script:
                return {
                    "checked": True,
                    "wrong_space": False,
                    "alert_error": False,
                    "total_count": 1,
                    "messages": [{"id": "mid_old_1", "text": "Got it!", "has_error": False, "has_retry": False, "pending": False}],
                }
            if "location.href" in script and "ClipboardEvent" not in script:
                return self.url
            if "ClipboardEvent" in script:
                return {"ok": True, "len": 7, "url": self.url}
            if "Send message" in script:
                return {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}
            if "cleared" in script:
                return {"found": True, "cleared": True, "len": 0}
            return None

    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, _StaleDupPage(), "twin_bridge")

    with pytest.raises(RuntimeError, match="matches=1/1"):
        client._web_send_message_once(prof, space_id, "Got it!")

    assert chat_vault.get_messages(space_id, account=prof.alias, limit=10)["messages"] == []


def test_web_send_message_confirms_markdown_and_uses_real_dom_message_id(tmp_path: Path) -> None:
    """Rendered DOM text (markdown stripped) confirms delivery and replaces fake web_sent_* ID with server ID."""
    space_id = "spaces/REAL_ID_1"
    prof, chat_vault, client, (fake_ctx, mock_bridge) = _setup_web_send_env(tmp_path, space_id)

    state = {"sent": False}

    class _ConfirmPage:
        url = f"https://chat.google.com/u/0/app/chat/{space_id.replace('spaces/', '')}"

        def __init__(self) -> None:
            self.keyboard = mock.MagicMock()

        def locator(self, _sel: str) -> Any:
            m = mock.MagicMock()
            m.first.count.return_value = 0
            return m

        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "maxTail" in script:
                msgs = (
                    [{"id": "AMqREAL_42", "text": "Status: All good!", "has_error": False, "has_retry": False, "pending": False}]
                    if state["sent"]
                    else []
                )
                return {"checked": True, "wrong_space": False, "alert_error": False, "total_count": len(msgs), "messages": msgs}
            if "location.href" in script and "ClipboardEvent" not in script:
                return self.url
            if "ClipboardEvent" in script:
                return {"ok": True, "len": len((arg or {}).get("text") or ""), "url": self.url}
            if "Send message" in script:
                state["sent"] = True
                return {"found": True, "clicked": True, "wasDisabled": False, "x": 800, "y": 600}
            if "cleared" in script:
                return {"found": True, "cleared": True, "len": 0}
            return None

    mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, _ConfirmPage(), "twin_bridge")

    res = client._web_send_message_once(prof, space_id, "**Status:** All _good_!")
    assert res["status"] == "sent_via_web"
    assert res["render_confirmed"] is True
    assert res["confirmed_message_id"] == f"{space_id}/messages/AMqREAL_42"
    stored = chat_vault.get_messages(space_id, account=prof.alias, limit=10)["messages"]
    assert len(stored) == 1
    assert stored[0]["message_id"] == f"{space_id}/messages/AMqREAL_42"


def test_poll_sent_message_confirmed_retries_error_once_and_rejects_unverified_states() -> None:
    # 1. Explicit send error with Retry button clicks Retry ONCE and confirms after recovery
    polls = {"n": 0, "retried": 0}

    class _RetryOncePage:
        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, script: str, _arg: Any = None) -> Any:
            if "maxTail" in script:
                polls["n"] += 1
                if polls["n"] == 1:
                    return {
                        "checked": True,
                        "wrong_space": False,
                        "alert_error": False,
                        "total_count": 1,
                        "messages": [{"id": "tmp_1", "text": "Hello retry", "has_error": True, "has_retry": True, "pending": False}],
                    }
                return {
                    "checked": True,
                    "wrong_space": False,
                    "alert_error": False,
                    "total_count": 1,
                    "messages": [{"id": "srv_ok_9", "text": "Hello retry", "has_error": False, "has_retry": False, "pending": False}],
                }
            if "retry" in script.lower():
                polls["retried"] += 1
                return {"clicked": True}
            return None

    pre = {"checked": True, "wrong_space": False, "alert_error": False, "total_count": 0, "messages": []}
    anchors = voice_web.build_send_match_anchors("Hello retry")
    res_ok = voice_web.poll_sent_message_confirmed(_RetryOncePage(), slug="S1", anchors=anchors, pre_snapshot=pre, attempts=4, interval_ms=1)
    assert res_ok["confirmed"] is True
    assert res_ok["retry_attempted"] is True
    assert res_ok["matched_message_id"] == "srv_ok_9"
    assert polls["retried"] == 1

    # 2. Eval failure / None result never falsely confirms delivery
    class _BrokenProbePage:
        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, _script: str, _arg: Any = None) -> Any:
            return None

    res_broken = voice_web.poll_sent_message_confirmed(_BrokenProbePage(), slug="S1", anchors=anchors, pre_snapshot=pre, attempts=2, interval_ms=1)
    assert res_broken["confirmed"] is False
    assert res_broken["checked"] is False

    # 3. Stuck "Sending..." pending state never confirms delivery
    class _PendingPage:
        def wait_for_timeout(self, _ms: float) -> None:
            pass

        def evaluate(self, _script: str, _arg: Any = None) -> Any:
            return {
                "checked": True,
                "wrong_space": False,
                "alert_error": False,
                "total_count": 1,
                "messages": [{"id": "tmp_p", "text": "Hello retry", "has_error": False, "has_retry": False, "pending": True}],
            }

    res_pending = voice_web.poll_sent_message_confirmed(_PendingPage(), slug="S1", anchors=anchors, pre_snapshot=pre, attempts=2, interval_ms=1)
    assert res_pending["confirmed"] is False
    assert res_pending["pending"] is True

    # 4. Mention chip expansion (@[Rowan] -> @Assistant Rowan) matches cleanly
    m_anchors = voice_web.build_send_match_anchors(
        "Hi @[Rowan]!",
        mentions=[{"raw": "@[Rowan]", "display_name": "Assistant Rowan"}],
    )
    assert "hi @rowan!" in m_anchors
    assert "hi @assistant rowan!" in m_anchors
