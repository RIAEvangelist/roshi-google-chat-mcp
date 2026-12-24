"""Fast sidebar unread-first + hot-space delta probing, optional Emissary cadence registration,
and Antigravity conversation auto-star helpers for Roshi's Google Chat MCP.

Zero-PII & cross-MCP blueprint:
- Normalizes volatile UI chrome (relative timestamps, typing indicators, read receipts, action
  buttons, compose footer) before hashing so 1-minute probes never trigger false positives.
- Probes the Google Chat sidebar in ONE `page.evaluate(...)` call, skipping dormant rooms with
  no unread signal while always scanning hot rooms, sidebar-unread/bold rooms, and cold-cache
  rooms — and falling back to a full sweep whenever unmapped unread badges appear or the sidebar
  is unavailable/collapsed.
- Optionally registers adaptive burst channels with `roshi-emissary-mcp`
  (`https://roshi.emissary.local/api/v1/cadence/channel`) and optionally stars the owning
  Antigravity conversation (`ConversationService/UpdateConversation`). Both degrade gracefully
  when offline or standalone.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any, Iterable

from .config_store import atomic_write_json, read_json_file
from .roshi_ecosystem import register_emissary_cadence_channel

DEFAULT_CHAT_BURST_OFFSETS: list[int] = [60 * i for i in range(1, 11)] + [900, 1200, 3000]
DEFAULT_BASELINE_SECONDS: int = 3600
DEFAULT_MIN_DELAY_SECONDS: int = 15

_FOOTER_MARKERS: tuple[tuple[str, int], ...] = (
    ("Google Workspace tools", 1800),
    ("Formatting options", 1800),
    ("New messagesJump to bottom", 1800),
    ("Jump to bottom", 1800),
)

SIDEBAR_PROBE_JS = r"""(arg) => {
  const curUrl = String(location.href || '');
  const specs = Array.isArray(arg && arg.specs) ? arg.specs : [];
  const unreadLabels = [];
  for (const el of document.querySelectorAll('[aria-label]')) {
    const lbl = String(el.getAttribute('aria-label') || '').trim();
    if (/unread/i.test(lbl) && !/toggle unread filter/i.test(lbl) && lbl.length < 180) {
      unreadLabels.push(lbl);
    }
  }
  const uniqueUnread = Array.from(new Set(unreadLabels));
  const navEls = Array.from(
    document.querySelectorAll('[data-group-id], [role="listitem"], [role="treeitem"], [role="option"], a')
  );
  const matchedUnread = [];
  const matchedKnownLabels = new Set();

  for (const spec of specs) {
    const sid = String(spec.space_id || '');
    const slug = String(spec.slug || '');
    const hint = String(spec.display_name || '');
    const hintLow = hint.toLowerCase();
    let hasUnread = false;

    for (const lbl of uniqueUnread) {
      const lblLow = lbl.toLowerCase();
      if ((hintLow && hintLow.length >= 2 && lblLow.includes(hintLow)) || (slug && lbl.includes(slug))) {
        hasUnread = true;
        matchedKnownLabels.add(lbl);
      }
    }

    if (!hasUnread && slug) {
      for (const el of navEls) {
        const gid = String(el.getAttribute('data-group-id') || '');
        const href = String(el.getAttribute('href') || '');
        const isMatch = (gid && gid.endsWith('/' + slug)) || (href && href.includes('/' + slug));
        if (!isMatch) continue;
        const aria = String(el.getAttribute('aria-label') || '');
        const txt = String(el.innerText || '').trim();
        if (/unread/i.test(aria) || /unread/i.test(txt)) {
          hasUnread = true;
          break;
        }
        const candidates = [el, ...Array.from(el.querySelectorAll('span, div')).slice(0, 12)];
        for (const child of candidates) {
          const fw = parseInt(getComputedStyle(child).fontWeight || '400', 10);
          if (fw >= 600 && String(child.innerText || '').trim()) {
            hasUnread = true;
            break;
          }
        }
        if (hasUnread) break;
      }
    }

    if (hasUnread && sid) {
      matchedUnread.push(sid);
    }
  }

  const unmappedUnread = uniqueUnread.filter(
    (l) => !matchedKnownLabels.has(l) && !/home shortcut|mentions shortcut|starred shortcut/i.test(l)
  );
  const sidebarVisible = navEls.some((el) => {
    const gid = String(el.getAttribute('data-group-id') || '');
    const href = String(el.getAttribute('href') || '');
    return gid.includes('/') || /\/(room|dm|space|chat)\//.test(href);
  });

  return {
    curUrl,
    sidebarVisible,
    matchedUnread: Array.from(new Set(matchedUnread)),
    unmappedUnread,
    unreadBadges: uniqueUnread.slice(0, 30),
  };
}"""

EXTRACT_SPACE_TAIL_JS = r"""(arg) => {
  const title = String(document.title || '');
  const url = String(location.href || '');
  const slug = String((arg && arg.slug) || '');
  const prevPrefix = String((arg && arg.prevPrefix) || '');

  const unreadItems = [];
  for (const el of document.querySelectorAll('[aria-label]')) {
    const lbl = String(el.getAttribute('aria-label') || '').trim();
    if (/unread/i.test(lbl) && !/toggle unread filter/i.test(lbl) && lbl.length < 180) {
      unreadItems.push(lbl);
    }
  }

  const mains = Array.from(document.querySelectorAll('[role="main"]'));
  const visibleMains = mains.filter((el) => {
    const r = el.getBoundingClientRect ? el.getBoundingClientRect() : { width: 1, height: 1 };
    return r.width > 0 && r.height > 0 && el.getAttribute('aria-hidden') !== 'true';
  });
  const main = visibleMains.length ? visibleMains[visibleMains.length - 1] : (mains[0] || null);
  if (!main) {
    return {
      ready: false,
      title,
      url,
      unread_badges: Array.from(new Set(unreadItems)).slice(0, 15),
      tail: '',
    };
  }

  const dg = String(
    main.getAttribute('data-group-id')
    || (main.closest && main.closest('[data-group-id]')?.getAttribute('data-group-id'))
    || ''
  ).trim();
  const rawMainText = String(main.innerText || '');
  const isSwapped = Boolean(prevPrefix && rawMainText.slice(0, 300) === prevPrefix);
  const slugMatches = !slug || url.includes(slug) || dg.endsWith('/' + slug) || dg.includes(slug);
  const dgMismatch = Boolean(slug && dg && !dg.endsWith('/' + slug) && !dg.includes(slug));

  const clone = main.cloneNode(true);
  clone.querySelectorAll('[role="textbox"], [contenteditable="true"]').forEach((n) => n.remove());
  const fullText = String(clone.innerText || '').trim();
  const cutIdx = fullText.search(/\nGoogle Workspace tools\b|\nFormatting options\b|\nNew messages\n?Jump to bottom\b/);
  const msgOnly = cutIdx >= 0 ? fullText.slice(0, cutIdx).trim() : fullText;
  const ready = Boolean(
    slugMatches && !dgMismatch && !isSwapped && !/etTimeout\(sj,b\)/i.test(msgOnly)
  );
  return {
    ready,
    title,
    url,
    unread_badges: Array.from(new Set(unreadItems)).slice(0, 15),
    tail: msgOnly.slice(-5000),
  };
}"""


def normalize_space_id(space: str) -> str:
    s = str(space or "").strip()
    if not s:
        return ""
    return s if s.startswith("spaces/") else f"spaces/{s}"


def space_slug(space_id: str) -> str:
    s = str(space_id or "").strip()
    return s.replace("spaces/", "", 1).strip() if s.startswith("spaces/") else s


def normalize_text_for_hash(text: str) -> str:
    """Strip volatile Google Chat UI chrome & relative timestamps before delta hashing."""
    cut = str(text or "")
    for marker, max_tail in _FOOTER_MARKERS:
        idx = cut.rfind(marker)
        if idx >= 0 and (len(cut) - idx) <= max_tail:
            cut = cut[:idx]
    # Strip "History is on" ONLY when it sits at the very trailing compose footer (never the top room header).
    cut = re.sub(r"\s*History is on\s*$", "", cut)
    cut = cut.replace("Only visible to you", "")
    cut = re.sub(r"\bUnread(?=[A-Z_a-z])|\bUnread\b", "", cut)
    cut = re.sub(r"(?:_+|[^\n,]{1,40})\s+is typing\b", "", cut, flags=re.IGNORECASE)
    cut = re.sub(
        r"Message viewed by everyone\. Press tab to navigate to the read receipts list\.",
        "",
        cut,
    )
    cut = re.sub(r":[\w-]+:", "", cut)
    cut = re.sub(r"Add reaction\d*", "", cut)
    cut = re.sub(r"(?:Edit|Reply in thread|Quote in reply|More actions)+", "", cut)
    cut = re.sub(r"\b\d{1,2}:\d{2}\s*(AM|PM)\b", "<T>", cut, flags=re.IGNORECASE)
    cut = re.sub(r"\b\d+\s*(min|mins|hr|hrs|sec|secs|hour|hours)\b", "<T>", cut, flags=re.IGNORECASE)
    cut = re.sub(r"\b(Just now|Now)\b", "<T>", cut, flags=re.IGNORECASE)
    cut = re.sub(r"\s+", " ", cut).strip()
    return cut


def compute_delta_hash(text: str, *, window_chars: int = 600) -> str:
    """Compute a stable 16-hex SHA-256 delta hash over the trailing normalized buffer window."""
    norm = normalize_text_for_hash(text)
    if window_chars > 0 and len(norm) > window_chars:
        window = norm[-window_chars:]
    else:
        window = norm
    return hashlib.sha256(window.encode("utf-8", errors="ignore")).hexdigest()[:16]


def build_sidebar_probe_specs(spaces: Iterable[dict[str, Any]]) -> list[dict[str, str]]:
    """Build safe sidebar-match specs for `SIDEBAR_PROBE_JS`."""
    specs: list[dict[str, str]] = []
    for sp in spaces:
        sid = str(sp.get("space_id") or "").strip()
        if not sid:
            continue
        specs.append(
            {
                "space_id": sid,
                "slug": space_slug(sid),
                "display_name": str(sp.get("display_name") or "").strip(),
            }
        )
    return specs


def plan_spaces_to_scan(
    all_spaces: list[dict[str, Any]],
    probe: dict[str, Any] | None,
    prev_snapshots: dict[str, dict[str, Any]],
    *,
    hot_spaces: Iterable[str] = (),
    force_all: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Select which spaces need inspection this tick based on sidebar unread state + hot list.

    Safety invariants:
    - Always falls back to a full sweep when `force_all=True`, when the sidebar probe failed or
      reported `sidebarVisible=False`, or when any `unmappedUnread` badge was observed.
    - Cold-cache rooms (missing prior `hash` in `prev_snapshots`) are always scanned once so
      newly created spaces never stay blind.
    - Orders the space already mounted in the active tab FIRST to skip one SPA navigation.
    """
    probe_dict = probe if isinstance(probe, dict) else {}
    cur_url = str(probe_dict.get("curUrl") or "")
    matched_unread = {normalize_space_id(s) for s in (probe_dict.get("matchedUnread") or []) if str(s).strip()}
    unmapped_unread = [str(x) for x in (probe_dict.get("unmappedUnread") or []) if str(x).strip()]
    sidebar_visible = bool(probe_dict.get("sidebarVisible", False)) if probe is not None else False

    hot_norm: set[str] = set()
    hot_raw_low: set[str] = set()
    for hs in hot_spaces or ():
        s = str(hs or "").strip()
        if not s:
            continue
        hot_raw_low.add(s.lower())
        if s.startswith("spaces/") or re.fullmatch(r"[A-Za-z0-9_-]{6,}", s):
            hot_norm.add(normalize_space_id(s))

    fallback_reason = ""
    if force_all:
        fallback_reason = "force_all"
    elif probe is None or not sidebar_visible:
        fallback_reason = "sidebar_unavailable"
    elif unmapped_unread:
        fallback_reason = "unmapped_unread"

    selected: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for sp in all_spaces:
        sid = normalize_space_id(str(sp.get("space_id") or ""))
        if not sid:
            continue
        dname_low = str(sp.get("display_name") or "").strip().lower()
        is_hot = (sid in hot_norm) or (dname_low and dname_low in hot_raw_low) or (sid.lower() in hot_raw_low)
        is_unread = sid in matched_unread
        is_cold = not bool((prev_snapshots.get(sid) or {}).get("hash"))

        if fallback_reason or is_hot or is_unread or is_cold:
            item = dict(sp)
            item["_scan_reasons"] = [
                r
                for r, flag in (
                    (fallback_reason, bool(fallback_reason)),
                    ("hot", is_hot),
                    ("unread", is_unread),
                    ("cold_cache", is_cold),
                )
                if flag
            ]
            selected.append(item)
        else:
            skipped.append(dict(sp))

    # Active mounted space goes first to save one SPA navigation.
    selected.sort(
        key=lambda sp: (
            0 if (space_slug(str(sp.get("space_id") or "")) and space_slug(str(sp.get("space_id") or "")) in cur_url) else 1
        )
    )
    meta = {
        "full_sweep": bool(fallback_reason),
        "fallback_reason": fallback_reason,
        "sidebar_visible": sidebar_visible,
        "matched_unread": sorted(matched_unread),
        "unmapped_unread": unmapped_unread,
        "unread_badges": [str(x) for x in (probe_dict.get("unreadBadges") or []) if str(x).strip()],
        "selected_count": len(selected),
        "skipped_count": len(skipped),
    }
    return selected, skipped, meta


def default_probe_snapshot_path(state_dir: Path | str, account: str) -> Path:
    safe_acct = re.sub(r"[^A-Za-z0-9._-]+", "_", (account or "default").strip()).strip("_") or "default"
    return Path(state_dir).expanduser() / f"fast_probe_snapshots_{safe_acct}.json"


def load_probe_snapshots(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        return {}
    try:
        raw = read_json_file(path)
        if isinstance(raw, dict):
            return {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}
    except Exception:
        pass
    return {}


def save_probe_snapshots(path: Path, snapshots: dict[str, dict[str, Any]]) -> Path:
    return atomic_write_json(path, snapshots, indent=2, ensure_ascii=False, mode=0o600)


def build_default_probe_command(
    *,
    account: str | None = None,
    hot_spaces: Iterable[str] = (),
) -> list[str]:
    cmd = [sys.executable, "-m", "gchat_mcp.cli", "watch", "probe"]
    if account:
        cmd.extend(["--account", str(account).strip()])
    for hs in hot_spaces:
        s = str(hs or "").strip()
        if s:
            cmd.extend(["--hot-space", s])
    return cmd


def maybe_register_emissary_cadence(
    cadence_spec: bool | dict[str, Any] | None,
    *,
    account: str | None = None,
    space: str | None = None,
    rule_name: str = "",
) -> dict[str, Any]:
    """Optionally register an adaptive burst channel in `roshi-emissary-mcp` for a watch rule."""
    if not cadence_spec:
        return {"requested": False, "registered": False}

    cfg: dict[str, Any] = dict(cadence_spec) if isinstance(cadence_spec, dict) else {}
    channel = str(cfg.get("channel") or "chat").strip().lower() or "chat"
    label = str(cfg.get("label") or (f"Google Chat ({rule_name})" if rule_name else "Google Chat")).strip()
    offsets = cfg.get("burst_offsets")
    if offsets is None:
        burst_offsets = list(DEFAULT_CHAT_BURST_OFFSETS)
    else:
        burst_offsets = [int(x) for x in offsets if int(x) > 0]
    baseline_seconds = int(cfg.get("baseline_seconds") or DEFAULT_BASELINE_SECONDS)
    min_delay_seconds = int(cfg.get("min_delay_seconds") or DEFAULT_MIN_DELAY_SECONDS)
    probe_timeout_seconds = (
        int(cfg["probe_timeout_seconds"])
        if cfg.get("probe_timeout_seconds") is not None
        else 90
    )
    hot_list = [space] if space else []
    probe_command = cfg.get("probe_command")
    if probe_command is None:
        probe_command = build_default_probe_command(account=account, hot_spaces=hot_list)
    elif isinstance(probe_command, list):
        probe_command = [str(x) for x in probe_command if str(x).strip()]
    else:
        probe_command = []

    res = register_emissary_cadence_channel(
        channel=channel,
        label=label,
        account=str(account or cfg.get("account") or ""),
        burst_offsets=burst_offsets,
        baseline_seconds=baseline_seconds,
        min_delay_seconds=min_delay_seconds,
        enabled=bool(cfg.get("enabled", True)),
        probe_command=probe_command,
        probe_timeout_seconds=probe_timeout_seconds,
    )
    return {
        "requested": True,
        "channel": channel,
        "baseline_seconds": baseline_seconds,
        "burst_offsets": burst_offsets,
        "min_delay_seconds": min_delay_seconds,
        "probe_command": probe_command,
        **res,
    }


def _call_conversation_service(
    method: str,
    payload: dict[str, Any],
    *,
    ls_address: str = "",
    csrf_token: str = "",
) -> dict[str, Any] | None:
    addr = (ls_address or os.environ.get("ANTIGRAVITY_LS_ADDRESS") or "").strip()
    csrf = (csrf_token or os.environ.get("ANTIGRAVITY_CSRF_TOKEN") or "").strip()
    if not addr or not csrf:
        return None
    host = addr.split(":", 1)[0].strip().lower()
    if host not in ("127.0.0.1", "localhost", "::1", "[::1]"):
        return None
    url = f"http://{addr}/product.v1.ConversationService/{method}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def maybe_star_conversation(
    conversation_id: str | None = None,
    *,
    starred: bool = True,
    ls_address: str = "",
    csrf_token: str = "",
) -> dict[str, Any]:
    """Star or unstar an Antigravity conversation via `ConversationService/UpdateConversation`.

    Degrades gracefully outside Antigravity (`status='skipped'`). When starring, preserves
    `was_already_starred` so disabling/deleting a rule never clobbers a user-set star.
    """
    cid = str(conversation_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()
    if not cid:
        return {"status": "skipped", "reason": "missing_conversation_id"}
    try:
        if starred:
            current = _call_conversation_service(
                "GetConversation",
                {"conversationId": cid},
                ls_address=ls_address,
                csrf_token=csrf_token,
            )
            if current is None:
                return {"status": "skipped", "reason": "no_ls_env", "conversation_id": cid}
            was_starred = bool((current.get("annotations") or {}).get("starred"))
            if not was_starred:
                _call_conversation_service(
                    "UpdateConversation",
                    {"conversationId": cid, "annotations": {"starred": True}},
                    ls_address=ls_address,
                    csrf_token=csrf_token,
                )
            return {
                "status": "starred",
                "conversation_id": cid,
                "was_already_starred": was_starred,
                "changed": not was_starred,
            }

        res = _call_conversation_service(
            "UpdateConversation",
            {"conversationId": cid, "annotations": {"starred": False}},
            ls_address=ls_address,
            csrf_token=csrf_token,
        )
        if res is None:
            return {"status": "skipped", "reason": "no_ls_env", "conversation_id": cid}
        return {"status": "unstarred", "conversation_id": cid, "changed": True}
    except Exception as exc:
        return {"status": "error", "conversation_id": cid, "error": str(exc)}
