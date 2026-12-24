"""Google Chat Web UI helpers for native voice messages, Wiz paste-send, and voice downloads.

Provides:
1. Native inline voice message injection via CDP `Runtime.evaluate(..., userGesture=True)`:
   - 1ms real `getUserMedia({audio: true})` prime + immediate `.stop()` so Chrome unlocks
     `enumerateDevices()` labels/deviceIds on freshly loaded tabs without capturing room audio.
   - Pure Web Audio `MediaStreamAudioDestinationNode` + ultra-quiet keepalive oscillator.
   - Safe chunked base64 staging (plus optional ffmpeg compression) to stay well below
     Chrome Native Messaging's 1 MB message payload cap.
   - Structured `microphone_permission_required` handling and guaranteed `finally` cleanup.
2. Auto-synthesis via `roshi-speech-mcp` local HTTP daemon (`/generate`) when text is supplied.
3. Reliable Wiz compose-box text sending via native `ClipboardEvent('paste')` + `space_id` URL guard.
4. Silent muted capture and cookie-authenticated download of untranscribed incoming voice messages.
"""

from __future__ import annotations

import base64
import http.cookiejar
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .twin_bridge_client import _focus_steal_allowed_by_env

CHROME_NATIVE_MSG_SAFE_B64_LIMIT = 650_000
VOICE_B64_CHUNK_SIZE = 400_000
MAX_VOICE_DURATION_SECONDS = 185.0
DEFAULT_SPEECH_API_URL = "http://127.0.0.1:8765"


def _loopback_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def infer_audio_extension(content_type: str) -> str:
    """Map an HTTP Content-Type header to an audio file extension."""
    ct = (content_type or "").lower()
    if "webm" in ct:
        return ".webm"
    if "ogg" in ct or "opus" in ct:
        return ".ogg"
    if "mp4" in ct or "m4a" in ct or "aac" in ct:
        return ".m4a"
    if "wav" in ct:
        return ".wav"
    if "flac" in ct:
        return ".flac"
    return ".mp3"


def infer_media_extension(content_type: str, file_name: str = "") -> str:
    """Map an HTTP Content-Type or filename to a normalized media extension."""
    ct = (content_type or "").split(";")[0].strip().lower()
    mapping = {
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/jpg": ".jpg",
        "image/webp": ".webp",
        "image/gif": ".gif",
        "image/svg+xml": ".svg",
        "image/bmp": ".bmp",
        "application/pdf": ".pdf",
        "text/plain": ".txt",
        "application/json": ".json",
        "video/mp4": ".mp4",
        "video/webm": ".webm",
    }
    if ct in mapping:
        return mapping[ct]
    if ct.startswith("audio/"):
        return infer_audio_extension(ct)
    suffix = Path(str(file_name or "").strip()).suffix.lower()
    if suffix and len(suffix) <= 10:
        return suffix
    if ct.startswith("image/"):
        return ".png"
    return ".bin"


def synthesize_speech_for_voice_message(
    text: str,
    *,
    voice_profile: str | None = None,
    speech_api_url: str | None = None,
    timeout: float = 90.0,
) -> dict[str, Any]:
    """Synthesize spoken audio locally via `roshi-speech-mcp`'s `/generate` HTTP endpoint."""
    clean_text = (text or "").strip()
    if not clean_text:
        raise ValueError("Provide non-empty `text` to synthesize a voice message.")

    base = (
        speech_api_url
        or os.environ.get("ROSHI_SPEECH_URL")
        or DEFAULT_SPEECH_API_URL
    ).strip().rstrip("/")
    url = f"{base}/generate"

    payload: dict[str, Any] = {
        "text": clean_text,
        "audio_format": "mp3",
        "format": "mp3",
        "chime": "",
        "play": False,
        "wait": False,
    }
    if voice_profile and voice_profile.strip():
        payload["voice_profile"] = voice_profile.strip()

    headers = {"Content-Type": "application/json"}
    token = (os.environ.get("ROSHI_SPEECH_DAEMON_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with _loopback_opener().open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(
            f"Roshi Speech synthesis at {url} failed (HTTP {exc.code}): {detail}"
        ) from exc
    except (urllib.error.URLError, OSError) as exc:
        raise RuntimeError(
            f"Roshi Speech local daemon is unreachable at {base} ({exc}). "
            "Start Roshi's Speech MCP trigger daemon (`manage_trigger_daemon(action='start')` / "
            "https://roshi.speech.local/) or pass an existing `audio_path` directly."
        ) from exc

    if not isinstance(data, dict):
        raise RuntimeError("Unexpected non-JSON-object response from Roshi Speech `/generate`.")
    file_info = data.get("file") if isinstance(data.get("file"), dict) else {}
    out_path_raw = str(data.get("path") or data.get("output_path") or file_info.get("path") or "").strip()
    if not out_path_raw:
        raise RuntimeError(f"Roshi Speech `/generate` did not return an audio file path: {data!r}")
    out_path = Path(out_path_raw)
    if not out_path.is_file():
        raise FileNotFoundError(f"Synthesized audio file does not exist: {out_path}")

    return {
        "audio_path": str(out_path),
        "duration_seconds": float(data.get("duration_seconds") or file_info.get("duration_seconds") or 0.0),
        "size_bytes": int(data.get("size_bytes") or file_info.get("size_bytes") or out_path.stat().st_size),
        "engine": str(data.get("engine") or ""),
        "voice_profile": voice_profile or str(data.get("voice_profile") or ""),
    }


def compress_audio_with_ffmpeg(audio_path: Path) -> Path | None:
    """Transcode audio to compact mono 22.05 kHz / 64 kbps MP3 in a temp file if ffmpeg is available."""
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        return None
    fd, tmp_name = tempfile.mkstemp(prefix="roshi_gchat_voice_", suffix=".mp3")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        proc = subprocess.run(
            [
                ffmpeg_bin,
                "-y",
                "-i",
                str(audio_path),
                "-ac",
                "1",
                "-ar",
                "22050",
                "-b:a",
                "64k",
                "-f",
                "mp3",
                str(tmp_path),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=60,
            check=False,
        )
        if proc.returncode == 0 and tmp_path.is_file() and tmp_path.stat().st_size > 0:
            return tmp_path
    except Exception:
        pass
    try:
        tmp_path.unlink(missing_ok=True)
    except OSError:
        pass
    return None


def prepare_voice_audio_payload(
    audio_path: Path | str,
    *,
    max_single_b64_bytes: int = CHROME_NATIVE_MSG_SAFE_B64_LIMIT,
    chunk_b64_size: int = VOICE_B64_CHUNK_SIZE,
    allow_ffmpeg_compress: bool = True,
) -> dict[str, Any]:
    """Read, optionally compress, and chunk base64 audio so no Native Messaging frame nears 1 MB."""
    src = Path(audio_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Voice audio file not found: {src}")
    raw = src.read_bytes()
    if not raw:
        raise ValueError(f"Voice audio file is empty: {src}")

    effective_bytes = raw
    compressed = False
    temp_path: Path | None = None
    est_b64 = ((len(raw) + 2) // 3) * 4

    if est_b64 > max_single_b64_bytes and allow_ffmpeg_compress:
        cand = compress_audio_with_ffmpeg(src)
        if cand is not None:
            comp_bytes = cand.read_bytes()
            if comp_bytes and len(comp_bytes) < len(raw):
                effective_bytes = comp_bytes
                compressed = True
                temp_path = cand
            else:
                try:
                    cand.unlink(missing_ok=True)
                except OSError:
                    pass

    b64 = base64.b64encode(effective_bytes).decode("ascii")
    step = max(64_000, min(int(chunk_b64_size), int(max_single_b64_bytes)))
    if len(b64) <= max_single_b64_bytes:
        chunks = [b64]
    else:
        chunks = [b64[i : i + step] for i in range(0, len(b64), step)]

    return {
        "source_path": str(src),
        "raw_bytes": len(raw),
        "payload_bytes": len(effective_bytes),
        "total_b64_bytes": len(b64),
        "chunks": chunks,
        "chunk_count": len(chunks),
        "compressed": compressed,
        "temp_path": temp_path,
    }


def _unwrap_cdp_eval_result(res: Any) -> Any:
    """Unwrap both raw CDP Runtime.evaluate and TWiN's Bridge double-wrapped `{'result': {...}}` replies."""
    cur = res
    # TWiN's Bridge wraps `cdp.command` responses in `{'result': <cdp_payload>}`.
    # Unwrap at most 2 outer result envelopes that contain a nested `result` or `exceptionDetails`.
    for _ in range(2):
        if not isinstance(cur, dict):
            return cur
        if cur.get("exceptionDetails"):
            desc = (
                ((cur["exceptionDetails"].get("exception") or {}).get("description"))
                or cur["exceptionDetails"].get("text")
                or "JavaScript exception during Runtime.evaluate"
            )
            raise RuntimeError(str(desc))
        inner = cur.get("result")
        if isinstance(inner, dict) and ("value" in inner or "result" in inner or "exceptionDetails" in inner):
            cur = inner
            continue
        break
    if isinstance(cur, dict):
        if cur.get("exceptionDetails"):
            desc = (
                ((cur["exceptionDetails"].get("exception") or {}).get("description"))
                or cur["exceptionDetails"].get("text")
                or "JavaScript exception during Runtime.evaluate"
            )
            raise RuntimeError(str(desc))
        if "value" in cur:
            return cur["value"]
    return cur


def bring_tab_to_front_if_allowed(page: Any, *, allow_focus: bool = False) -> bool:
    """Dispatch CDP `Page.bringToFront` only when explicitly requested or enabled via config/env."""
    page_client = getattr(page, "client", None)
    state_dir = getattr(page_client, "state_dir", None)
    account = getattr(page_client, "account_hint", None) or None
    if not (allow_focus or _focus_steal_allowed_by_env(state_dir=state_dir, account=account)):
        return False
    if not (hasattr(page, "client") and hasattr(page, "tab_id")):
        return False
    try:
        page.client.dispatch(
            "cdp.command",
            {"tabId": page.tab_id, "method": "Page.bringToFront", "params": {}},
            timeout=5.0,
        )
        return True
    except Exception:
        return False


def eval_with_user_gesture(page: Any, expression: str, *, timeout: float = 45.0) -> Any:
    """Evaluate an async JS expression with CDP `userGesture=True` (needed for AudioContext/gUM)."""
    # TWiN's Bridge page: dispatch CDP Runtime.evaluate directly with userGesture=True
    if hasattr(page, "client") and hasattr(page, "tab_id"):
        if hasattr(page, "_debugger_attached"):
            page._debugger_attached = True
        res = page.client.dispatch(
            "cdp.command",
            {
                "tabId": page.tab_id,
                "method": "Runtime.evaluate",
                "params": {
                    "expression": expression,
                    "awaitPromise": True,
                    "userGesture": True,
                    "returnByValue": True,
                },
            },
            timeout=timeout,
        )
        return _unwrap_cdp_eval_result(res)

    # Playwright live CDP page: use page.context.new_cdp_session(page)
    ctx = getattr(page, "context", None)
    if ctx is not None and hasattr(ctx, "new_cdp_session"):
        cdp = ctx.new_cdp_session(page)
        try:
            res = cdp.send(
                "Runtime.evaluate",
                {
                    "expression": expression,
                    "awaitPromise": True,
                    "userGesture": True,
                    "returnByValue": True,
                },
            )
            return _unwrap_cdp_eval_result(res)
        finally:
            try:
                cdp.detach()
            except Exception:
                pass

    # Fallback for test doubles / non-CDP pages
    return page.evaluate(f"() => ({expression})")


def build_voice_prime_and_hook_js(
    space_slug: str,
    *,
    inline_b64: str | None = None,
    max_duration_seconds: float = MAX_VOICE_DURATION_SECONDS,
) -> str:
    """Build the CDP userGesture JS expression that primes real gUM, hooks Web Audio, and opens the recorder."""
    slug_json = json.dumps(space_slug)
    b64_expr = json.dumps(inline_b64) if inline_b64 is not None else "(window.__roshiVoiceChunks || []).join('')"
    max_dur = float(max_duration_seconds)
    return f"""(async () => {{
  const expectedSlug = {slug_json};
  if (expectedSlug && !String(location.href || '').includes(expectedSlug)) {{
    return {{ok: false, reason: 'wrong_space_url', url: String(location.href || '')}};
  }}
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {{
    return {{ok: false, reason: 'media_devices_unavailable'}};
  }}

  const realGum = window.__roshiRealGum || navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  window.__roshiRealGum = realGum;

  // 1ms real getUserMedia() prime -> immediate .stop() so Chrome unlocks enumerateDevices()
  // labels/deviceIds on freshly loaded tabs (zero room audio is ever recorded).
  let primedLabel = '';
  let primedDevId = 'default';
  try {{
    const prime = await realGum({{audio: true, video: false}});
    const pt = prime.getAudioTracks()[0];
    if (pt) {{
      primedLabel = pt.label || '';
      primedDevId = (pt.getSettings && pt.getSettings().deviceId) || 'default';
    }}
    prime.getTracks().forEach(t => t.stop());
  }} catch (e) {{
    return {{
      ok: false,
      reason: 'microphone_permission_required',
      err: String(e),
      errName: (e && e.name) ? String(e.name) : ''
    }};
  }}

  const b64 = {b64_expr};
  if (!b64) {{
    return {{ok: false, reason: 'empty_audio_payload'}};
  }}
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);

  const ctx = new (window.AudioContext || window.webkitAudioContext)({{sampleRate: 48000}});
  await ctx.resume();
  const decoded = await ctx.decodeAudioData(bytes.buffer.slice(0));
  if (decoded.duration > {max_dur}) {{
    try {{ await ctx.close(); }} catch (e) {{}}
    return {{ok: false, reason: 'audio_too_long', duration: decoded.duration}};
  }}

  const dest = ctx.createMediaStreamDestination();
  const osc = ctx.createOscillator();
  const g = ctx.createGain();
  g.gain.value = 0.00001;
  osc.connect(g);
  g.connect(dest);
  osc.start();

  window.__roshiNativeVoice = {{ctx, decoded, dest, osc, gumCalls: 0, done: false}};

  navigator.mediaDevices.getUserMedia = async (constraints) => {{
    window.__roshiNativeVoice.gumCalls++;
    if (ctx.state === 'suspended') await ctx.resume();
    const reqDev = constraints && constraints.audio && constraints.audio.deviceId;
    const devId = typeof reqDev === 'string'
      ? reqDev
      : (reqDev && (reqDev.exact || reqDev.ideal)) || primedDevId;
    const track = dest.stream.getAudioTracks()[0];
    try {{
      Object.defineProperty(track, 'label', {{
        get: () => primedLabel || 'Roshi Studio Microphone',
        configurable: true
      }});
      const origGS = track.getSettings.bind(track);
      track.getSettings = () => Object.assign(origGS(), {{
        deviceId: devId,
        sampleRate: 48000,
        channelCount: 1
      }});
    }} catch (e) {{}}
    return dest.stream;
  }};

  const micBtn = Array.from(document.querySelectorAll('button, [role="button"]')).find(b =>
    /Add voice message/i.test(b.getAttribute('aria-label') || b.innerText || '') &&
    b.getBoundingClientRect().width > 0
  );
  if (!micBtn) {{
    return {{ok: false, reason: 'no_mic_btn'}};
  }}
  micBtn.click();
  return {{
    ok: true,
    ctxState: ctx.state,
    duration: decoded.duration,
    primedLabel,
    primedDevId
  }};
}})()"""


VOICE_RESTORE_JS = """() => {
  try {
    if (window.__roshiRealGum && navigator.mediaDevices) {
      navigator.mediaDevices.getUserMedia = window.__roshiRealGum;
    }
  } catch (e) {}
  try {
    if (window.__roshiNativeVoice && window.__roshiNativeVoice.osc) {
      window.__roshiNativeVoice.osc.stop();
    }
  } catch (e) {}
  try {
    if (window.__roshiNativeVoice && window.__roshiNativeVoice.ctx) {
      window.__roshiNativeVoice.ctx.close();
    }
  } catch (e) {}
  window.__roshiNativeVoice = null;
  window.__roshiVoiceChunks = [];
  return {restored: true};
}"""


def build_clipboard_paste_js() -> str:
    """Return a Playwright/Bridge arrow function that replaces any draft and pastes via native ClipboardEvent('paste')."""
    return """(payload) => {
  const expectedSlug = payload && payload.slug ? String(payload.slug) : '';
  const msg = payload && payload.text ? String(payload.text) : '';
  const href = String(location.href || '');
  if (expectedSlug && !href.includes(expectedSlug)) {
    return {ok: false, reason: 'wrong_space_url', url: href};
  }
  const boxes = Array.from(document.querySelectorAll('[role="textbox"][contenteditable="true"]'))
    .filter(el => el.getBoundingClientRect && el.getBoundingClientRect().width > 0);
  const box = boxes.length
    ? boxes[boxes.length - 1]
    : document.querySelector('[role="textbox"][contenteditable="true"]');
  if (!box) return {ok: false, reason: 'no_box', url: href};
  box.focus();
  const prevLen = (box.innerText || box.textContent || '').trim().length;
  if (prevLen > 0) {
    try {
      const range = document.createRange();
      range.selectNodeContents(box);
      const sel = window.getSelection();
      if (sel) {
        sel.removeAllRanges();
        sel.addRange(range);
      }
      document.execCommand('selectAll', false, null);
      document.execCommand('delete', false, null);
    } catch (e) {}
  }
  try {
    const dt = new DataTransfer();
    dt.setData('text/plain', msg);
    const evt = new ClipboardEvent('paste', {
      clipboardData: dt,
      bubbles: true,
      cancelable: true
    });
    box.dispatchEvent(evt);
  } catch (e) {
    return {ok: false, reason: 'paste_exception', err: String(e), url: href};
  }
  return {
    ok: true,
    len: (box.innerText || box.textContent || '').trim().length,
    prevLen,
    url: href
  };
}"""


CLICK_SEND_BUTTON_JS = """() => {
  const btns = Array.from(document.querySelectorAll('button, [role="button"]')).filter(x =>
    /Send message/i.test((x.getAttribute('aria-label') || '') + ' ' + (x.innerText || '')) &&
    x.getBoundingClientRect && x.getBoundingClientRect().width > 0
  );
  const b = btns.length ? btns[btns.length - 1] : null;
  if (!b) return {found: false, clicked: false, wasDisabled: true, x: 0, y: 0};
  const rect = b.getBoundingClientRect();
  const cx = Math.round(rect.left + rect.width / 2);
  const cy = Math.round(rect.top + rect.height / 2);
  const wasDis = Boolean(b.disabled || b.getAttribute('aria-disabled') === 'true');
  if (!wasDis) {
    try { b.scrollIntoView({block: 'nearest'}); } catch (e) {}
    b.click();
  }
  return {found: true, clicked: !wasDis, wasDisabled: wasDis, x: cx, y: cy};
}"""


CHECK_COMPOSE_CLEARED_JS = """() => {
  const boxes = Array.from(document.querySelectorAll('[role="textbox"][contenteditable="true"]'))
    .filter(el => el.getBoundingClientRect && el.getBoundingClientRect().width > 0);
  const box = boxes.length
    ? boxes[boxes.length - 1]
    : document.querySelector('[role="textbox"][contenteditable="true"]');
  if (!box) return {found: false, cleared: false, len: -1};
  const len = (box.innerText || box.textContent || '').trim().length;
  return {found: true, cleared: len === 0, len};
}"""


def poll_compose_cleared(
    page: Any,
    *,
    attempts: int = 5,
    interval_ms: int = 500,
) -> tuple[bool, int]:
    """Poll CHECK_COMPOSE_CLEARED_JS strictly; never assumes cleared=True on error or missing box."""
    cleared = False
    remaining_len = -1
    for _ in range(max(1, int(attempts))):
        page.wait_for_timeout(interval_ms)
        try:
            chk = page.evaluate(CHECK_COMPOSE_CLEARED_JS)
        except Exception:
            continue
        if isinstance(chk, dict) and "cleared" in chk:
            if "len" in chk and chk["len"] is not None:
                try:
                    remaining_len = int(chk["len"])
                except Exception:
                    pass
            found_ok = chk.get("found", True) is not False
            cleared = bool(chk["cleared"]) and found_ok
            if cleared:
                return True, 0
    return False, remaining_len


def dispatch_trusted_web_send(page: Any, *, btn_coords: tuple[int, int] | None = None) -> dict[str, Any]:
    """Attempt trusted CDP userGesture Send click / mouse click / Enter key on a Google Chat compose tab."""
    outcome: dict[str, Any] = {"gesture_clicked": False, "cdp_mouse_clicked": False, "cdp_enter_sent": False}
    has_cdp = hasattr(page, "client") and hasattr(page, "tab_id")

    # 1. Try clicking the Send button inside a CDP userGesture=True evaluation
    btn_res: Any = None
    if has_cdp:
        try:
            btn_res = eval_with_user_gesture(page, f"({CLICK_SEND_BUTTON_JS})()", timeout=8.0)
            if isinstance(btn_res, dict) and btn_res.get("clicked"):
                outcome["gesture_clicked"] = True
                if btn_coords is None and int(btn_res.get("x") or 0) > 0 and int(btn_res.get("y") or 0) > 0:
                    btn_coords = (int(btn_res["x"]), int(btn_res["y"]))
        except Exception:
            btn_res = None

    # Quick check if gesture click already cleared compose
    try:
        page.wait_for_timeout(450)
        chk = page.evaluate(CHECK_COMPOSE_CLEARED_JS)
        if isinstance(chk, dict) and chk.get("cleared") is True and chk.get("found", True) is not False:
            outcome["cleared"] = True
            return outcome
    except Exception:
        pass

    # 2. If still not cleared and we have Send button coordinates + CDP, dispatch a real trusted mouse click
    if has_cdp and btn_coords and btn_coords[0] > 0 and btn_coords[1] > 0:
        cx, cy = btn_coords
        try:
            page.client.dispatch(
                "cdp.command",
                {
                    "tabId": page.tab_id,
                    "method": "Input.dispatchMouseEvent",
                    "params": {"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": 1},
                },
                timeout=8.0,
            )
            page.client.dispatch(
                "cdp.command",
                {
                    "tabId": page.tab_id,
                    "method": "Input.dispatchMouseEvent",
                    "params": {"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": 1},
                },
                timeout=8.0,
            )
            outcome["cdp_mouse_clicked"] = True
        except Exception:
            pass

        try:
            page.wait_for_timeout(450)
            chk = page.evaluate(CHECK_COMPOSE_CLEARED_JS)
            if isinstance(chk, dict) and chk.get("cleared") is True and chk.get("found", True) is not False:
                outcome["cleared"] = True
                return outcome
        except Exception:
            pass

    # 3. Focus the compose textbox and dispatch a real trusted CDP Enter key
    if has_cdp:
        try:
            page.evaluate(
                """() => {
                  const boxes = Array.from(document.querySelectorAll('[role="textbox"][contenteditable="true"]'))
                    .filter(el => el.getBoundingClientRect && el.getBoundingClientRect().width > 0);
                  const box = boxes.length ? boxes[boxes.length - 1] : document.querySelector('[role="textbox"][contenteditable="true"]');
                  if (box) box.focus();
                }"""
            )
            page.client.dispatch(
                "cdp.command",
                {
                    "tabId": page.tab_id,
                    "method": "Input.dispatchKeyEvent",
                    "params": {
                        "type": "keyDown",
                        "key": "Enter",
                        "code": "Enter",
                        "text": "\r",
                        "windowsVirtualKeyCode": 13,
                        "nativeVirtualKeyCode": 13,
                    },
                },
                timeout=8.0,
            )
            page.client.dispatch(
                "cdp.command",
                {
                    "tabId": page.tab_id,
                    "method": "Input.dispatchKeyEvent",
                    "params": {
                        "type": "keyUp",
                        "key": "Enter",
                        "code": "Enter",
                        "windowsVirtualKeyCode": 13,
                        "nativeVirtualKeyCode": 13,
                    },
                },
                timeout=8.0,
            )
            outcome["cdp_enter_sent"] = True
        except Exception:
            pass

    outcome["cleared"] = False
    return outcome


def normalize_send_snippet(text: str) -> str:
    """Normalize sent or rendered Google Chat message text for resilient post-send matching."""
    raw = str(text or "").replace("\u00a0", " ")
    if not raw.strip():
        return ""
    raw = re.sub(r"@\[([^\n\]]+)\]", r"@\1", raw)
    raw = raw.replace("```", " ").replace("`", "")
    raw = re.sub(r"(?<!\w)~([^~\n]+)~(?!\w)", r"\1", raw)
    raw = re.sub(r"\*{1,3}([^\n*]+?)\*{1,3}", r"\1", raw)
    raw = re.sub(r"(?<![A-Za-z0-9_])_{1,2}([^_\n]+?)_{1,2}(?![A-Za-z0-9_])", r"\1", raw)
    return re.sub(r"\s+", " ", raw).strip().lower()


def build_send_match_anchors(
    text: str,
    *,
    mentions: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Build normalized text anchor snippets (including mention-chip expansions) for DOM confirmation."""
    variants = [str(text or "")]
    if mentions:
        expanded = str(text or "")
        changed = False
        for m in mentions:
            if not isinstance(m, dict):
                continue
            raw_tok = str(m.get("raw") or "").strip()
            disp = str(m.get("display_name") or "").lstrip("@").strip()
            if raw_tok and disp and raw_tok in expanded:
                expanded = expanded.replace(raw_tok, f"@{disp}")
                changed = True
        if changed:
            variants.append(expanded)

    anchors: list[str] = []
    for variant in variants:
        norm = normalize_send_snippet(variant)
        if not norm:
            continue
        if len(norm) > 80:
            cut = norm[:64]
            sp_idx = cut.rfind(" ")
            anchor = (cut[:sp_idx] if sp_idx >= 32 else cut).strip()
        else:
            anchor = norm
        if anchor and anchor not in anchors:
            anchors.append(anchor)
    return anchors


INSPECT_TAIL_MESSAGES_JS = r"""(arg) => {
  const targetSlug = String((arg && arg.targetSlug) || '').trim();
  const maxTail = Math.max(1, Number((arg && arg.maxTail) || 40));
  const mains = Array.from(document.querySelectorAll('[role="main"]'));
  const visibleMains = mains.filter((el) => {
    const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width: 1, height: 1};
    return r.width > 0 && r.height > 0 && el.getAttribute('aria-hidden') !== 'true';
  });
  let scopeRoot = null;
  if (targetSlug) {
    const pool = visibleMains.length ? visibleMains : mains;
    const matched = pool.find((el) => {
      const dg = String(
        el.getAttribute('data-group-id')
        || el.closest?.('[data-group-id]')?.getAttribute('data-group-id')
        || ''
      ).trim();
      return dg && (dg.endsWith('/' + targetSlug) || dg.includes(targetSlug));
    });
    if (matched) {
      scopeRoot = matched;
    } else if (pool.length) {
      const active = pool[pool.length - 1];
      const dg = String(
        active.getAttribute('data-group-id')
        || active.closest?.('[data-group-id]')?.getAttribute('data-group-id')
        || ''
      ).trim();
      if (dg && !dg.endsWith('/' + targetSlug) && !dg.includes(targetSlug)) {
        return {checked: true, wrong_space: true, alert_error: false, total_count: 0, messages: []};
      }
      scopeRoot = active;
    }
  }
  if (!scopeRoot) {
    scopeRoot = (visibleMains.length ? visibleMains[visibleMains.length - 1] : mains[0]) || document;
  }

  let nodes = Array.from(
    scopeRoot.querySelectorAll('div[role="group"][data-id], [data-message-multiplat-item-id]')
  ).filter((el) => !el.closest?.('[role="navigation"]') && el.getAttribute('role') !== 'main');

  if (!nodes.length) {
    const allCandidates = Array.from(
      scopeRoot.querySelectorAll('c-wiz[data-topic-id], [data-message-id], [data-created-timestamp]')
    ).filter((el) => {
      if (el.closest?.('[role="navigation"]')) return false;
      const dg = el.closest?.('[data-group-id]');
      if (dg && dg.getAttribute('role') !== 'main') return false;
      return true;
    });
    nodes = allCandidates.filter((el) => {
      if (!el.hasAttribute('data-message-id') && el.querySelector?.('[data-message-id]')) {
        return false;
      }
      return true;
    });
  }
  if (!nodes.length) {
    nodes = Array.from(scopeRoot.querySelectorAll('[role="listitem"]')).filter(
      (el) => !el.hasAttribute('data-group-id') && !el.closest?.('[role="navigation"]')
    );
  }

  const errRx = /message not sent|failed to send|couldn't send|not delivered|tap to retry|click to retry/i;
  const sendingRx = /(?:^|\s)sending\.\.\.(?:\s|$)/i;
  const alertError = Array.from(document.querySelectorAll('[role="alert"]')).some((al) =>
    /message not sent|failed to send|couldn't send|unable to send/i.test(String(al.innerText || al.textContent || ''))
  );

  const messages = nodes.slice(-maxTail).map((el) => {
    const nestedMid = el.querySelector ? (el.querySelector('[data-message-id]')?.getAttribute('data-message-id') || '') : '';
    const mid = String(el.getAttribute('data-message-id') || el.getAttribute('data-id') || nestedMid || '').trim();
    const bodyEl = el.querySelector ? el.querySelector('[jsname="bgckF"]') : null;
    const bodyText = bodyEl ? String(bodyEl.innerText || bodyEl.textContent || '') : '';
    const fullText = String(el.innerText || el.textContent || '');
    const text = (bodyText || fullText).replace(/\u00a0/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 600);
    const hasRetry = Array.from(el.querySelectorAll ? el.querySelectorAll('button, [role="button"]') : []).some((b) =>
      /^retry$/i.test(String(b.getAttribute('aria-label') || b.innerText || '').trim())
    );
    return {
      id: mid,
      text,
      has_error: errRx.test(fullText),
      has_retry: hasRetry,
      pending: sendingRx.test(fullText),
    };
  });

  return {
    checked: true,
    wrong_space: false,
    alert_error: alertError,
    total_count: nodes.length,
    messages,
  };
}"""


CLICK_RETRY_SEND_JS = r"""(arg) => {
  const targetSlug = String((arg && arg.targetSlug) || '').trim();
  const mains = Array.from(document.querySelectorAll('[role="main"]'));
  const visibleMains = mains.filter((el) => {
    const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width: 1, height: 1};
    return r.width > 0 && r.height > 0 && el.getAttribute('aria-hidden') !== 'true';
  });
  let scopeRoot = (visibleMains.length ? visibleMains[visibleMains.length - 1] : mains[0]) || document;
  if (targetSlug) {
    const pool = visibleMains.length ? visibleMains : mains;
    const matched = pool.find((el) => {
      const dg = String(el.getAttribute('data-group-id') || el.closest?.('[data-group-id]')?.getAttribute('data-group-id') || '').trim();
      return dg && (dg.endsWith('/' + targetSlug) || dg.includes(targetSlug));
    });
    if (matched) scopeRoot = matched;
  }
  const btns = Array.from(scopeRoot.querySelectorAll('button, [role="button"]')).filter((b) =>
    /^retry$/i.test(String(b.getAttribute('aria-label') || b.innerText || '').trim()) &&
    !b.disabled &&
    b.getAttribute('aria-disabled') !== 'true'
  );
  if (!btns.length) return {clicked: false};
  btns[btns.length - 1].click();
  return {clicked: true};
}"""


def snapshot_tail_messages(
    page: Any,
    *,
    slug: str = "",
    max_tail: int = 40,
) -> dict[str, Any]:
    """Read a lightweight snapshot of the active space's trailing DOM messages."""
    try:
        res = page.evaluate(
            INSPECT_TAIL_MESSAGES_JS,
            {"targetSlug": str(slug or "").strip(), "maxTail": int(max_tail)},
        )
    except Exception:
        return {"checked": False, "wrong_space": False, "alert_error": False, "total_count": 0, "messages": []}
    if not isinstance(res, dict) or res.get("checked") is not True:
        return {"checked": False, "wrong_space": False, "alert_error": False, "total_count": 0, "messages": []}
    return res


def _evaluate_send_confirmation(
    pre_snapshot: dict[str, Any],
    cur_snapshot: dict[str, Any],
    anchors: list[str],
) -> dict[str, Any]:
    pre_ok = isinstance(pre_snapshot, dict) and pre_snapshot.get("checked") is True
    cur_ok = isinstance(cur_snapshot, dict) and cur_snapshot.get("checked") is True
    if not cur_ok:
        return {
            "confirmed": False,
            "checked": False,
            "wrong_space": False,
            "matched_message_id": "",
            "matching_count": 0,
            "pre_matching_count": 0,
            "total_count": 0,
            "send_error": False,
            "has_retry": False,
            "pending": False,
        }
    if cur_snapshot.get("wrong_space") is True:
        return {
            "confirmed": False,
            "checked": True,
            "wrong_space": True,
            "matched_message_id": "",
            "matching_count": 0,
            "pre_matching_count": 0,
            "total_count": int(cur_snapshot.get("total_count") or 0),
            "send_error": False,
            "has_retry": False,
            "pending": False,
        }

    pre_msgs = [m for m in (pre_snapshot.get("messages") or []) if isinstance(m, dict)] if pre_ok else []
    cur_msgs = [m for m in (cur_snapshot.get("messages") or []) if isinstance(m, dict)]
    pre_all_ids = {str(m.get("id") or "").strip() for m in pre_msgs if str(m.get("id") or "").strip()}

    def _matches(msg: dict[str, Any]) -> bool:
        norm = normalize_send_snippet(str(msg.get("text") or ""))
        return bool(anchors and norm and any(a in norm for a in anchors))

    pre_matches = [m for m in pre_msgs if _matches(m)]
    cur_matches = [m for m in cur_msgs if _matches(m)]
    pre_match_count = len(pre_matches)
    cur_match_count = len(cur_matches)
    new_id_matches = [
        m
        for m in cur_matches
        if str(m.get("id") or "").strip() and str(m.get("id") or "").strip() not in pre_all_ids
    ]

    is_new = bool(pre_ok and (new_id_matches or (cur_match_count > pre_match_count)))
    target = new_id_matches[-1] if new_id_matches else (cur_matches[-1] if (is_new and cur_matches) else None)
    alert_error = bool(cur_snapshot.get("alert_error"))
    node_error = bool(target and target.get("has_error"))
    send_error = bool(alert_error or node_error)
    has_retry = bool(target and target.get("has_retry"))
    pending = bool(target and target.get("pending"))
    matched_id = str(target.get("id") or "").strip() if target else ""
    confirmed = bool(is_new and not send_error and not pending)

    return {
        "confirmed": confirmed,
        "checked": True,
        "wrong_space": False,
        "pre_baseline_missing": not pre_ok,
        "matched_message_id": matched_id,
        "matching_count": cur_match_count,
        "pre_matching_count": pre_match_count,
        "total_count": int(cur_snapshot.get("total_count") or len(cur_msgs)),
        "send_error": send_error,
        "has_retry": has_retry,
        "pending": pending,
    }


def poll_sent_message_confirmed(
    page: Any,
    *,
    slug: str,
    anchors: list[str],
    pre_snapshot: dict[str, Any],
    attempts: int = 10,
    interval_ms: int = 600,
    soft_refresh_cb: Any = None,
    retry_failed_send: bool = True,
) -> dict[str, Any]:
    """Confirm that a newly sent message actually renders in the live message list without send errors."""
    total_attempts = max(1, int(attempts))
    mid_attempt = total_attempts // 2
    retry_attempted = False
    last_eval: dict[str, Any] = {
        "confirmed": False,
        "checked": False,
        "wrong_space": False,
        "matched_message_id": "",
        "matching_count": 0,
        "pre_matching_count": 0,
        "total_count": 0,
        "send_error": False,
        "has_retry": False,
        "pending": False,
        "retry_attempted": False,
    }

    for idx in range(total_attempts):
        if idx > 0 and idx == mid_attempt and callable(soft_refresh_cb):
            try:
                soft_refresh_cb(page)
            except Exception:
                pass
        page.wait_for_timeout(interval_ms)
        cur_snap = snapshot_tail_messages(page, slug=slug)
        ev = _evaluate_send_confirmation(pre_snapshot, cur_snap, anchors)
        ev["retry_attempted"] = retry_attempted
        last_eval = ev
        if ev["confirmed"]:
            return ev
        if (
            retry_failed_send
            and not retry_attempted
            and ev.get("send_error")
            and ev.get("has_retry")
        ):
            try:
                r_res = page.evaluate(CLICK_RETRY_SEND_JS, {"targetSlug": str(slug or "").strip()})
                if isinstance(r_res, dict) and r_res.get("clicked"):
                    retry_attempted = True
                    last_eval["retry_attempted"] = True
            except Exception:
                pass
    return last_eval


def microphone_permission_error_payload(
    *,
    account: str,
    space_id: str,
    space_name: str,
    detail: str = "",
) -> dict[str, Any]:
    """Build a structured actionable error payload when Chrome lacks mic permission on chat.google.com."""
    return {
        "dry_run": False,
        "status": "microphone_permission_required",
        "account": account,
        "space_id": space_id,
        "space_name": space_name,
        "error": (
            "One-time microphone permission is required on https://chat.google.com in this Chrome profile "
            "so Google Chat enables its Audio Recording Dialog. Open https://chat.google.com in that Chrome "
            "profile, click the 'Add voice message' microphone icon once, click 'Allow' in Chrome's prompt, "
            "and retry."
        ),
        "detail": detail,
        "action_required": "grant_chrome_mic_permission_once",
    }


def send_native_voice_on_page(
    page: Any,
    space_slug: str,
    audio_path: Path | str,
    *,
    account: str,
    space_id: str,
    space_name: str,
    max_single_b64_bytes: int = CHROME_NATIVE_MSG_SAFE_B64_LIMIT,
    chunk_b64_size: int = VOICE_B64_CHUNK_SIZE,
    allow_ffmpeg_compress: bool = True,
) -> dict[str, Any]:
    """Inject, record, stop, and send a native Google Chat inline voice message on an open space tab."""
    prep = prepare_voice_audio_payload(
        audio_path,
        max_single_b64_bytes=max_single_b64_bytes,
        chunk_b64_size=chunk_b64_size,
        allow_ffmpeg_compress=allow_ffmpeg_compress,
    )
    temp_path: Path | None = prep.get("temp_path")
    chunks: list[str] = prep["chunks"]

    try:
        # Close any stale Audio Recording Dialog first
        try:
            page.evaluate(
                "() => document.querySelector('[aria-label=\"Audio Recording Dialog\"] button[aria-label=\"Close\"]')?.click()"
            )
            page.wait_for_timeout(400)
        except Exception:
            pass

        # Stage chunks sequentially if audio exceeds single-frame Native Messaging safe cap
        inline_b64: str | None = chunks[0] if len(chunks) == 1 else None
        if inline_b64 is None:
            page.evaluate("() => { window.__roshiVoiceChunks = []; return true; }")
            for chunk in chunks:
                page.evaluate("(c) => { window.__roshiVoiceChunks.push(c); return window.__roshiVoiceChunks.length; }", chunk)

        expr = build_voice_prime_and_hook_js(space_slug, inline_b64=inline_b64)
        setup_res = eval_with_user_gesture(page, expr, timeout=60.0) or {}
        if not isinstance(setup_res, dict) or not setup_res.get("ok"):
            reason = str((setup_res or {}).get("reason") or "setup_failed")
            if reason == "microphone_permission_required":
                return microphone_permission_error_payload(
                    account=account,
                    space_id=space_id,
                    space_name=space_name,
                    detail=str((setup_res or {}).get("err") or ""),
                )
            if reason == "wrong_space_url":
                raise RuntimeError(
                    f"Refusing to send voice message: active tab URL {(setup_res or {}).get('url')!r} "
                    f"does not match target space {space_id!r}."
                )
            if reason == "audio_too_long":
                dur = float((setup_res or {}).get("duration") or 0.0)
                raise ValueError(
                    f"Audio clip is {dur:.1f}s, exceeding Google Chat's ~3 minute voice message limit."
                )
            if reason == "no_mic_btn":
                raise RuntimeError(
                    "Could not find the 'Add voice message' button in the active Google Chat compose bar."
                )
            raise RuntimeError(f"Failed to initialize Google Chat voice recorder: {setup_res!r}")

        duration_sec = float(setup_res.get("duration") or 0.0)

        # Wait up to 8s for Audio Recording Dialog -> enabled 'Start recording' button
        started = False
        last_dlg_text = ""
        for _ in range(16):
            dlg = page.evaluate(
                """() => {
                  const d = document.querySelector('[aria-label="Audio Recording Dialog"]');
                  if (!d) return {hasDialog: false, clicked: false, text: '', recordingDisabled: false};
                  const txt = String(d.innerText || '');
                  const btns = Array.from(d.querySelectorAll('button, [role="button"]'));
                  const startB = btns.find(x => {
                    const aria = (x.getAttribute('aria-label') || '') + ' ' + (x.innerText || '');
                    return /Start recording/i.test(aria) && !/disabled/i.test(aria) && !x.disabled && x.getAttribute('aria-disabled') !== 'true';
                  });
                  if (startB) {
                    startB.click();
                    return {hasDialog: true, clicked: true, text: txt, recordingDisabled: false};
                  }
                  const recDisabled = /Recording disabled/i.test(txt) || btns.some(x => /Recording disabled/i.test(x.getAttribute('aria-label') || ''));
                  return {hasDialog: true, clicked: false, text: txt, recordingDisabled: recDisabled};
                }"""
            ) or {}
            if isinstance(dlg, dict):
                last_dlg_text = str(dlg.get("text") or "")
                if dlg.get("clicked"):
                    started = True
                    break
            page.wait_for_timeout(500)

        if not started:
            if "recording disabled" in last_dlg_text.lower():
                return microphone_permission_error_payload(
                    account=account,
                    space_id=space_id,
                    space_name=space_name,
                    detail="Audio Recording Dialog showed 'Recording disabled'.",
                )
            raise RuntimeError(
                f"Audio Recording Dialog did not expose an enabled 'Start recording' button (dialog text: {last_dlg_text[:200]!r})."
            )

        # Wait for countdown (if any) until 'Stop recording' appears
        for _ in range(25):
            has_stop = page.evaluate(
                """() => {
                  const d = document.querySelector('[aria-label="Audio Recording Dialog"]');
                  if (!d) return false;
                  const btns = Array.from(d.querySelectorAll('button, [role="button"]'));
                  return btns.some(b => /Stop recording|Stop|Pause|Finish/i.test(b.getAttribute('aria-label') || '') && !b.disabled);
                }"""
            )
            if has_stop:
                break
            page.wait_for_timeout(250)

        # Play decoded buffer into the live MediaStreamAudioDestinationNode
        play_res = page.evaluate(
            """() => {
              const s = window.__roshiNativeVoice;
              if (!s || !s.ctx || !s.decoded || !s.dest) return {started: false};
              const src = s.ctx.createBufferSource();
              src.buffer = s.decoded;
              src.connect(s.dest);
              src.onended = () => { s.done = true; };
              src.start(s.ctx.currentTime + 0.15);
              return {started: true, dur: s.decoded.duration};
            }"""
        ) or {}
        if not isinstance(play_res, dict) or not play_res.get("started"):
            raise RuntimeError("Failed to start Web Audio playback into MediaStreamDestination.")

        play_dur = float(play_res.get("dur") or duration_sec or 1.0)
        time.sleep(play_dur + 0.8)

        # Click 'Stop recording'
        stop_res = page.evaluate(
            """() => {
              const d = document.querySelector('[aria-label="Audio Recording Dialog"]');
              if (!d) return {stopped: false};
              const stopB = Array.from(d.querySelectorAll('button, [role="button"]')).find(b =>
                /Stop recording|Stop|Finish|Done/i.test((b.getAttribute('aria-label') || '') + ' ' + (b.innerText || '')) && !b.disabled
              );
              if (stopB) {
                stopB.click();
                return {stopped: true};
              }
              return {stopped: false};
            }"""
        ) or {}
        if not isinstance(stop_res, dict) or not stop_res.get("stopped"):
            raise RuntimeError("Failed to click 'Stop recording' in Audio Recording Dialog.")

        # Poll up to 6s for post-stop 'Send' button and click it
        sent_ok = False
        for _ in range(12):
            page.wait_for_timeout(500)
            send_res = page.evaluate(
                """() => {
                  const d = document.querySelector('[aria-label="Audio Recording Dialog"]');
                  if (!d) return {sent: false, noDialog: true};
                  const btns = Array.from(d.querySelectorAll('button, [role="button"]'));
                  let b = btns.find(x =>
                    /^Send$/i.test((x.innerText || x.getAttribute('aria-label') || '').trim()) &&
                    !x.disabled && x.getAttribute('aria-disabled') !== 'true'
                  );
                  if (!b) {
                    b = btns.find(x =>
                      /Send|Attach|Insert/i.test((x.getAttribute('aria-label') || '') + ' ' + (x.innerText || '')) &&
                      !x.disabled && x.getAttribute('aria-disabled') !== 'true'
                    );
                  }
                  if (b) {
                    b.click();
                    return {sent: true, label: (b.innerText || b.getAttribute('aria-label') || '').trim()};
                  }
                  return {sent: false};
                }"""
            ) or {}
            if isinstance(send_res, dict) and send_res.get("sent"):
                sent_ok = True
                break

        if not sent_ok:
            raise RuntimeError("Post-recording 'Send' button did not appear or remained disabled in Audio Recording Dialog.")

        page.wait_for_timeout(3000)
        return {
            "dry_run": False,
            "status": "sent_voice_via_web",
            "account": account,
            "space_id": space_id,
            "space_name": space_name,
            "duration_seconds": round(play_dur, 2),
            "compressed_for_bridge": bool(prep["compressed"]),
            "chunk_count": int(prep["chunk_count"]),
            "payload_b64_bytes": int(prep["total_b64_bytes"]),
        }
    finally:
        try:
            page.evaluate(VOICE_RESTORE_JS)
        except Exception:
            pass
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


def select_voice_download_url(
    captured_urls: list[str] | None,
    perf_urls: list[str] | None = None,
    audio_srcs: list[str] | None = None,
    *,
    pre_existing_urls: set[str] | list[str] | None = None,
) -> str | None:
    """Select the best newly captured authenticated Google Chat voice audio download URL."""
    seen_before = {str(u) for u in (pre_existing_urls or []) if u}
    captured_set = {
        str(u).strip() for u in (captured_urls or []) if str(u or "").strip().startswith(("http://", "https://"))
    }
    ordered: list[str] = []
    for bucket in (captured_urls or [], audio_srcs or [], perf_urls or []):
        for raw in bucket:
            u = str(raw or "").strip()
            if u.startswith(("http://", "https://")) and u not in ordered:
                ordered.append(u)

    if not ordered:
        return None

    def _score(u: str) -> tuple[int, int, int, int, int]:
        low = u.lower()
        is_captured = 1 if u in captured_set else 0
        is_new = 1 if u not in seen_before else 0
        is_download = 1 if ("get_attachment_url" in low and "download_url" in low) else 0
        is_attachment = 1 if "get_attachment_url" in low else 0
        is_audio = 1 if any(tok in low for tok in ("audio", "voice", "opus", "webm", "m4a", "mpeg", "mp4")) else 0
        return (is_captured, is_new, is_download, is_attachment, is_audio)

    # Prefer highest score; break ties by latest captured occurrence
    best_idx = 0
    best_key = (*_score(ordered[0]), 0)
    for idx, u in enumerate(ordered):
        key = (*_score(u), idx)
        if key > best_key:
            best_key = key
            best_idx = idx
    return ordered[best_idx]


def download_authenticated_url(
    url: str,
    cookies: list[dict[str, Any]],
    *,
    timeout: float = 25.0,
    min_bytes: int = 1,
    reject_html: bool = True,
    default_content_type: str = "application/octet-stream",
) -> tuple[bytes, str]:
    """Download an authenticated Google Chat attachment URL using session cookies."""
    target = str(url or "").strip()
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid attachment download URL: {url!r}")

    jar = http.cookiejar.CookieJar()
    for ck in cookies or []:
        if not isinstance(ck, dict):
            continue
        name = str(ck.get("name") or "").strip()
        dom = str(ck.get("domain") or "").strip()
        if not name or not dom:
            continue
        exp_raw = ck.get("expires")
        expires = int(exp_raw) if isinstance(exp_raw, (int, float)) and exp_raw > 0 else None
        c_obj = http.cookiejar.Cookie(
            version=0,
            name=name,
            value=str(ck.get("value") or ""),
            port=None,
            port_specified=False,
            domain=dom,
            domain_specified=True,
            domain_initial_dot=dom.startswith("."),
            path=str(ck.get("path") or "/") or "/",
            path_specified=True,
            secure=bool(ck.get("secure", True)),
            expires=expires,
            discard=False,
            comment=None,
            comment_url=None,
            rest={},
            rfc2109=False,
        )
        jar.set_cookie(c_obj)

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(jar),
    )
    req = urllib.request.Request(
        target,
        headers={
            "User-Agent": "Mozilla/5.0",
            "Referer": "https://chat.google.com/",
        },
    )
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read()
        ct = str(resp.headers.get("Content-Type") or default_content_type).split(";")[0].strip().lower()
    if reject_html and ct.startswith("text/html"):
        raise RuntimeError(
            "Authenticated attachment download returned an HTML login/redirect page instead of media bytes."
        )
    if len(data) < int(min_bytes):
        raise RuntimeError(
            f"Downloaded attachment was unexpectedly small ({len(data)} bytes, content-type={ct!r})."
        )
    return data, ct


def download_authenticated_audio(
    url: str,
    cookies: list[dict[str, Any]],
    *,
    timeout: float = 25.0,
) -> tuple[bytes, str, str]:
    """Download an authenticated Google Chat audio attachment using session cookies."""
    try:
        data, ct = download_authenticated_url(
            url,
            cookies,
            timeout=timeout,
            min_bytes=128,
            reject_html=True,
            default_content_type="audio/mpeg",
        )
    except RuntimeError as exc:
        msg = str(exc).replace("Downloaded attachment was unexpectedly small", "Downloaded voice attachment was unexpectedly small")
        raise RuntimeError(msg) from exc
    return data, ct, infer_audio_extension(ct)


VOICE_CAPTURE_HOOK_JS = """(playIndex) => {
  const prePerf = performance.getEntriesByType('resource').map(r => r.name);
  window.__roshiCapturedAudioUrls = [];
  if (!window.__roshiOrigFetch) {
    window.__roshiOrigFetch = window.fetch;
    window.fetch = function(input, init) {
      const url = typeof input === 'string' ? input : (input && input.url) || '';
      if (/get_attachment_url|attachment|audio|voice|download/i.test(url)) {
        window.__roshiCapturedAudioUrls.push(url);
      }
      return window.__roshiOrigFetch.apply(this, arguments);
    };
  }
  if (!window.__roshiOrigPlay) {
    window.__roshiOrigPlay = HTMLMediaElement.prototype.play;
    HTMLMediaElement.prototype.play = function() {
      this.muted = true;
      if (this.src) window.__roshiCapturedAudioUrls.push(this.src);
      if (this.currentSrc) window.__roshiCapturedAudioUrls.push(this.currentSrc);
      setTimeout(() => { try { this.pause(); } catch (e) {} }, 50);
      return Promise.resolve();
    };
  }
  const plays = Array.from(document.querySelectorAll('button, [role="button"]')).filter(b =>
    /^Play$/i.test((b.getAttribute('aria-label') || b.innerText || '').trim()) &&
    b.getBoundingClientRect && b.getBoundingClientRect().width > 0
  );
  if (!plays.length) {
    return {clicked: false, playCount: 0, prePerf};
  }
  let idx = Number(playIndex);
  if (Number.isNaN(idx)) idx = -1;
  if (idx < 0) idx = plays.length + idx;
  if (idx < 0 || idx >= plays.length) {
    return {clicked: false, playCount: plays.length, outOfRange: true, prePerf};
  }
  plays[idx].click();
  return {clicked: true, playCount: plays.length, clickedIndex: idx, prePerf};
}"""


VOICE_CAPTURE_COLLECT_JS = """() => {
  const perf = performance.getEntriesByType('resource')
    .map(r => r.name)
    .filter(u => /get_attachment_url|audio|voice|opus|webm|m4a|mp4|mpeg/i.test(u));
  const audios = Array.from(document.querySelectorAll('audio'))
    .map(a => a.src || a.currentSrc)
    .filter(Boolean);
  return {
    captured: window.__roshiCapturedAudioUrls || [],
    perf: perf.slice(-20),
    audios
  };
}"""


VOICE_CAPTURE_RESTORE_JS = """() => {
  try {
    if (window.__roshiOrigFetch) {
      window.fetch = window.__roshiOrigFetch;
      window.__roshiOrigFetch = null;
    }
  } catch (e) {}
  try {
    if (window.__roshiOrigPlay) {
      HTMLMediaElement.prototype.play = window.__roshiOrigPlay;
      window.__roshiOrigPlay = null;
    }
  } catch (e) {}
  window.__roshiCapturedAudioUrls = [];
  return {restored: true};
}"""


def capture_and_download_voice_on_page(
    context: Any,
    page: Any,
    *,
    play_index: int = -1,
    wait_ms: int = 2500,
) -> dict[str, Any]:
    """Silently capture a voice message's authenticated download URL (muted, zero playback) and download bytes."""
    pre_perf: list[str] = []
    try:
        hook_res = page.evaluate(VOICE_CAPTURE_HOOK_JS, int(play_index)) or {}
        if not isinstance(hook_res, dict) or not hook_res.get("clicked"):
            count = int((hook_res or {}).get("playCount") or 0)
            if (hook_res or {}).get("outOfRange"):
                raise IndexError(f"Voice message play_index={play_index} out of range (found {count} Play buttons).")
            raise LookupError("No voice message Play buttons found in the active Google Chat space.")
        pre_perf = list(hook_res.get("prePerf") or [])
        page.wait_for_timeout(max(500, int(wait_ms)))
        collected = page.evaluate(VOICE_CAPTURE_COLLECT_JS) or {}
    finally:
        try:
            page.evaluate(VOICE_CAPTURE_RESTORE_JS)
        except Exception:
            pass

    target_url = select_voice_download_url(
        collected.get("captured") if isinstance(collected, dict) else [],
        collected.get("perf") if isinstance(collected, dict) else [],
        collected.get("audios") if isinstance(collected, dict) else [],
        pre_existing_urls=pre_perf,
    )
    if not target_url:
        raise LookupError("Clicked Play on voice message, but no authenticated audio download URL was captured.")

    # Pull fresh cookies from TWiN's Bridge or Playwright BrowserContext
    if hasattr(page, "client") and hasattr(page.client, "get_cookies"):
        cookies = page.client.get_cookies(domains=["google.com", "chat.google.com", "googleusercontent.com"])
    else:
        cookies = context.cookies(["https://chat.google.com", "https://google.com", "https://googleusercontent.com"])

    data, content_type, ext = download_authenticated_audio(target_url, cookies)
    parsed = urllib.parse.urlparse(target_url)
    return {
        "data": data,
        "content_type": content_type,
        "extension": ext,
        "source_host": parsed.hostname or "chat.google.com",
        "play_count": int(hook_res.get("playCount") or 0),
        "clicked_index": int(hook_res.get("clickedIndex") or 0),
    }
