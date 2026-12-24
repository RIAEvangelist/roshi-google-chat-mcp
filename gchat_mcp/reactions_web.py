"""Google Chat Web UI helpers for scraping, adding, and removing emoji reactions.

Supports both TWiN's Bridge (`TwinBridgePage`) and Playwright `Page` across:
1. Scraping existing reaction chips (`div.dIC9Jb`, `aria-label` summaries, `<img alt>`)
   by walking up cleanly to each message's single-message wrapper without bleeding
   into sibling messages.
2. Adding reactions via direct chip +1 click (when a chip exists with `reacted_by_me=False`),
   no-op `already_reacted` detection, or opening the `Add reaction` emoji picker dialog,
   searching/selecting Unicode emojis or shortcodes, and verifying chip appearance.
3. Removing reactions by locating the user's own reaction chip (`reacted_by_me=True`)
   and clicking it to toggle off, with verification.
"""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Any

from .voice_web import bring_tab_to_front_if_allowed, eval_with_user_gesture

_VARIATION_SELECTOR_16 = "\ufe0f"

# Common Slack/Google Chat shortcodes -> Unicode emoji
EMOJI_SHORTCODE_MAP: dict[str, str] = {
    "+1": "👍",
    "thumbsup": "👍",
    "thumbs_up": "👍",
    "like": "👍",
    "-1": "👎",
    "thumbsdown": "👎",
    "thumbs_down": "👎",
    "heart": "❤️",
    "red_heart": "❤️",
    "love": "❤️",
    "white_check_mark": "✅",
    "check_mark_button": "✅",
    "check": "✅",
    "checkmark": "✅",
    "heavy_check_mark": "✔️",
    "x": "❌",
    "cross_mark": "❌",
    "eyes": "👀",
    "tada": "🎉",
    "party": "🎉",
    "party_popper": "🎉",
    "pray": "🙏",
    "folded_hands": "🙏",
    "thanks": "🙏",
    "fire": "🔥",
    "lit": "🔥",
    "rocket": "🚀",
    "100": "💯",
    "hundred_points": "💯",
    "joy": "😂",
    "laugh": "😂",
    "laughing": "😆",
    "smile": "😄",
    "grin": "😁",
    "grinning": "😀",
    "blush": "😊",
    "heart_eyes": "😍",
    "thinking": "🤔",
    "thinking_face": "🤔",
    "clap": "👏",
    "clapping_hands": "👏",
    "wave": "👋",
    "waving_hand": "👋",
    "star": "⭐",
    "sparkles": "✨",
    "warning": "⚠️",
    "partying_face": "🥳",
    "muscle": "💪",
    "flexed_biceps": "💪",
    "sunglasses": "😎",
    "sob": "😭",
    "exploding_head": "🤯",
    "raised_hands": "🙌",
    "ok_hand": "👌",
    "bulb": "💡",
    "light_bulb": "💡",
    "bell": "🔔",
    "pin": "📌",
    "pushpin": "📌",
    "memo": "📝",
    "coffee": "☕",
    "trophy": "🏆",
}

# Preferred Google Chat emoji picker search terms keyed by VS16-stripped Unicode emoji
EMOJI_SEARCH_NAME_MAP: dict[str, list[str]] = {
    "👍": ["thumbs", "thumbs up", "+1"],
    "👎": ["thumbs", "thumbs down", "-1"],
    "❤": ["heart", "red heart"],
    "✅": ["check", "check mark", "white heavy check mark"],
    "✔": ["check", "check mark"],
    "❌": ["cross", "cross mark"],
    "👀": ["eyes"],
    "🎉": ["party", "tada"],
    "🙏": ["pray", "folded hands"],
    "🔥": ["fire"],
    "🚀": ["rocket"],
    "💯": ["100", "hundred"],
    "😂": ["joy", "tears"],
    "😄": ["smile", "grinning"],
    "😀": ["grinning"],
    "😊": ["smile", "blush"],
    "😍": ["heart eyes"],
    "🤔": ["thinking"],
    "👏": ["clap", "clapping"],
    "👋": ["wave", "waving"],
    "⭐": ["star"],
    "✨": ["sparkles"],
    "⚠": ["warning"],
    "🥳": ["party"],
    "💪": ["muscle", "biceps"],
    "😎": ["sunglasses"],
    "😭": ["cry", "crying"],
    "🤯": ["exploding"],
    "🙌": ["hands", "raising"],
    "👌": ["ok"],
    "💡": ["bulb", "light"],
    "🔔": ["bell"],
    "📌": ["pin", "pushpin"],
    "📝": ["memo"],
    "☕": ["coffee"],
    "🏆": ["trophy"],
}


def strip_variation_selectors(text: str) -> str:
    """Strip Unicode variation selector-16 for resilient emoji equality checks."""
    return (text or "").replace(_VARIATION_SELECTOR_16, "").strip()


def resolve_emoji_query(raw_emoji: str) -> dict[str, Any]:
    """Normalize a Unicode emoji or shortcode into canonical Unicode + picker search terms."""
    raw = (raw_emoji or "").strip()
    if not raw:
        raise ValueError("Provide a non-empty `emoji` (e.g. '👍', '✅', or ':thumbsup:').")

    norm_key = re.sub(r"[\s-]+", "_", raw.strip(":")).lower()
    unicode_emoji = EMOJI_SHORTCODE_MAP.get(norm_key, "")
    if not unicode_emoji and any(ord(ch) > 127 for ch in raw):
        unicode_emoji = raw

    canonical = strip_variation_selectors(unicode_emoji) if unicode_emoji else ""
    search_terms: list[str] = []

    def _add_term(term: str) -> None:
        t = " ".join(str(term or "").split()).strip()
        if t and t.lower() not in {x.lower() for x in search_terms}:
            search_terms.append(t)

    if canonical and canonical in EMOJI_SEARCH_NAME_MAP:
        for t in EMOJI_SEARCH_NAME_MAP[canonical]:
            _add_term(t)

    if unicode_emoji:
        for ch in unicode_emoji:
            if ch == _VARIATION_SELECTOR_16 or ord(ch) < 128:
                continue
            uname = unicodedata.name(ch, "")
            if uname:
                cleaned = re.sub(r"\b(sign|symbol|emoji modifier.*)\b", "", uname.lower()).strip()
                _add_term(cleaned or uname.lower())
                if uname.lower() != cleaned:
                    _add_term(uname.lower())
                break

    if not unicode_emoji or raw.startswith(":") or raw.isascii():
        spaced = " ".join(raw.strip(":").replace("_", " ").replace("-", " ").split())
        _add_term(spaced)
        _add_term(raw.strip(":"))

    return {
        "raw": raw,
        "emoji": unicode_emoji or raw,
        "unicode": unicode_emoji,
        "canonical": canonical,
        "search_terms": search_terms,
    }


def _reacted_by_me_from_aria(aria_label: str) -> bool:
    """Infer whether the signed-in user reacted from a Google Chat reaction chip aria-label."""
    text = re.sub(r"Press\s+.*?\s+to view people who reacted\.?", "", aria_label or "", flags=re.IGNORECASE).strip()
    if not text:
        return False
    return bool(
        re.search(
            r"(?:^|\.\s*|,\s*|\band\s+)You\b(?=\s+(?:reacted|and\b)|,|$)|\byou\s+reacted\b",
            text,
            flags=re.IGNORECASE,
        )
    )


def _normalize_chip_record(raw_chip: dict[str, Any]) -> dict[str, Any]:
    aria = str(raw_chip.get("aria_label") or "").strip()
    emoji = str(raw_chip.get("emoji") or "").strip()
    try:
        count = max(1, int(raw_chip.get("count") or 1))
    except (TypeError, ValueError):
        count = 1
    reacted_by_me = bool(raw_chip.get("reacted_by_me")) or _reacted_by_me_from_aria(aria)
    senders = raw_chip.get("senders")
    if not isinstance(senders, list):
        senders = []
    return {
        "emoji": emoji,
        "count": count,
        "reacted_by_me": reacted_by_me,
        "aria_label": aria,
        "senders": senders,
    }


# Shared DOM helper functions injected into browser evaluations
_SHARED_DOM_JS = r"""
const __stripVs16 = (s) => String(s || '').replace(/\uFE0F/g, '').trim();

const __isReactionChipNode = (node) => {
  if (!node || !node.getAttribute) return false;
  const aria = (node.getAttribute('aria-label') || '').trim();
  if (/^Add reaction$/i.test(aria) || /^Show people who reacted/i.test(aria) || /^More reactions/i.test(aria)) {
    return false;
  }
  if (aria && (/\breaction\./i.test(aria) || /\breacted\b/i.test(aria))) {
    return true;
  }
  if (node.classList && node.classList.contains('dIC9Jb') && node.querySelector('img[alt], img[aria-label]')) {
    return true;
  }
  return false;
};

const __findAddReactionBtn = (root) => {
  if (!root || !root.querySelectorAll) return null;
  const sels = [
    'button[aria-label="Add reaction"]',
    '[role="button"][aria-label="Add reaction"]',
    'button[aria-label*="Add reaction" i]',
    '[role="button"][aria-label*="Add reaction" i]',
    'button[data-tooltip*="Add reaction" i]',
    '[role="button"][data-tooltip*="Add reaction" i]',
  ];
  for (const s of sels) {
    const found = root.querySelector(s);
    if (found) return found;
  }
  const btns = Array.from(root.querySelectorAll('button, [role="button"]'));
  return btns.find((b) => {
    const a = ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('data-tooltip') || '')).trim();
    return /\bAdd reaction\b/i.test(a) || (/^React\b/i.test(a) && !/Show people who reacted/i.test(a));
  }) || null;
};

const __findMessageReactionScope = (el) => {
  if (!el) return null;
  if (el.getAttribute && el.getAttribute('role') === 'group' && (el.hasAttribute('data-id') || el.hasAttribute('data-message-multiplat-item-id'))) {
    return el;
  }
  const closestGroup = el.closest ? el.closest('div[role="group"][data-id], [data-message-multiplat-item-id]') : null;
  if (closestGroup && !closestGroup.closest('[role="navigation"]')) {
    return closestGroup;
  }
  const hasChips = (root) => {
    const nodes = root.querySelectorAll ? root.querySelectorAll('[aria-label], div.dIC9Jb') : [];
    for (const n of nodes) {
      if (__isReactionChipNode(n)) return true;
    }
    return false;
  };
  let best = el;
  let cur = el;
  for (let depth = 0; depth < 12 && cur && cur !== document.body; depth++) {
    if (cur.hasAttribute && (
      cur.getAttribute('role') === 'main' ||
      cur.getAttribute('role') === 'navigation' ||
      cur.getAttribute('role') === 'list' ||
      (cur.hasAttribute('data-group-id') && cur.getAttribute('role') !== 'main')
    )) {
      break;
    }
    const msgIds = cur.querySelectorAll ? cur.querySelectorAll('[data-message-id], div[role="group"][data-id]') : [];
    if (msgIds.length > 1) break;
    const tsNodes = cur.querySelectorAll ? cur.querySelectorAll('[data-created-timestamp]') : [];
    if (msgIds.length === 0 && tsNodes.length > 1) break;
    const foundChips = hasChips(cur);
    const foundAdd = Boolean(__findAddReactionBtn(cur));
    if (foundChips || foundAdd) {
      best = cur;
      if (foundChips && foundAdd) break;
    }
    cur = cur.parentElement;
  }
  return best;
};

const __reactedByMeFromAria = (aria) => {
  const cleaned = String(aria || '').replace(/Press\s+.*?\s+to view people who reacted\.?/i, '').trim();
  if (!cleaned) return false;
  return /(?:^|\.\s*|,\s*|\band\s+)You\b(?=\s+(?:reacted|and\b)|,|$)|\byou\s+reacted\b/i.test(cleaned);
};

const __extractReactionChipsWithNodes = (scope) => {
  if (!scope || !scope.querySelectorAll) return [];
  const rawNodes = Array.from(scope.querySelectorAll('[aria-label], div.dIC9Jb')).filter(__isReactionChipNode);
  const chipNodes = [];
  for (const n of rawNodes) {
    if (chipNodes.some((existing) => existing.contains(n) || n.contains(existing))) {
      continue;
    }
    chipNodes.push(n);
  }
  const out = [];
  const seenEmoji = new Set();
  for (const node of chipNodes) {
    const aria = (node.getAttribute('aria-label') || '').trim();
    const img = node.querySelector('img[alt], img[aria-label]');
    let emoji = ((img && (img.getAttribute('alt') || img.getAttribute('aria-label'))) || '').trim();
    if (!emoji && aria) {
      const m = aria.match(/^(.+?)\s+reaction\b/i);
      if (m) emoji = m[1].trim();
    }
    if (!emoji) {
      const txt = (node.innerText || node.textContent || '').replace(/\d+/g, '').trim();
      if (txt) emoji = txt.split(/\s+/)[0];
    }
    if (!emoji) continue;
    const canon = __stripVs16(emoji);
    if (seenEmoji.has(canon)) continue;
    seenEmoji.add(canon);

    let count = 1;
    const innerDigits = (node.innerText || node.textContent || '').match(/\b(\d+)\b/);
    if (innerDigits) {
      count = Math.max(1, parseInt(innerDigits[1], 10));
    } else if (aria) {
      const otherM = aria.match(/(\d+)\s+other\s+pe(?:rson|ople)/i);
      const countM = aria.match(/(\d+)\s+reaction/i);
      if (otherM) {
        count = parseInt(otherM[1], 10) + (__reactedByMeFromAria(aria) ? 1 : 0);
      } else if (countM) {
        count = parseInt(countM[1], 10);
      }
    }
    out.push({
      node,
      emoji,
      canonical: canon,
      count,
      reacted_by_me: __reactedByMeFromAria(aria),
      aria_label: aria,
      senders: [],
    });
  }
  return out;
};

const __queryAllDeep = (root, selector) => {
  const out = [];
  if (!root || !root.querySelectorAll) return out;
  const seen = new Set();
  const visit = (node) => {
    if (!node || !node.querySelectorAll) return;
    try {
      for (const el of node.querySelectorAll(selector)) {
        if (!seen.has(el)) {
          seen.add(el);
          out.push(el);
        }
      }
    } catch (e) {}
    try {
      for (const el of node.querySelectorAll('*')) {
        if (el && el.shadowRoot) visit(el.shadowRoot);
      }
    } catch (e) {}
  };
  visit(root);
  return out;
};

const __closestDeep = (node, selector) => {
  let cur = node;
  while (cur) {
    if (cur.closest) {
      const hit = cur.closest(selector);
      if (hit) return hit;
    }
    const root = cur.getRootNode ? cur.getRootNode() : null;
    cur = root && root.host ? root.host : null;
  }
  return null;
};

const __collectCandidateMessages = (targetSlug) => {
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
        || el.closest('[data-group-id]')?.getAttribute('data-group-id')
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
        || active.closest('[data-group-id]')?.getAttribute('data-group-id')
        || ''
      ).trim();
      // Never scrape messages if the active pane explicitly belongs to a different space!
      if (dg && !dg.endsWith('/' + targetSlug) && !dg.includes(targetSlug)) {
        return [];
      }
      scopeRoot = active;
    }
  }
  if (!scopeRoot) {
    scopeRoot = (visibleMains.length ? visibleMains[visibleMains.length - 1] : mains[0]) || document;
  }
  const groups = Array.from(
    scopeRoot.querySelectorAll('div[role="group"][data-id], [data-message-multiplat-item-id]')
  ).filter((el) => !el.closest('[role="navigation"]') && el.getAttribute('role') !== 'main');
  if (groups.length) return groups;

  const allCandidates = Array.from(
    scopeRoot.querySelectorAll('c-wiz[data-topic-id], [data-message-id], [data-created-timestamp]')
  ).filter((el) => {
    if (el.closest('[role="navigation"]')) return false;
    const dg = el.closest('[data-group-id]');
    if (dg && dg.getAttribute('role') !== 'main') return false;
    return true;
  });
  const filtered = allCandidates.filter((el) => {
    if (!el.hasAttribute('data-message-id') && el.querySelector('[data-message-id]')) {
      return false;
    }
    return true;
  });
  if (filtered.length) return filtered;
  return Array.from(scopeRoot.querySelectorAll('[role="listitem"]')).filter(
    (el) => !el.hasAttribute('data-group-id') && !el.closest('[role="navigation"]')
  );
};

const __findTargetMessageElement = (opts) => {
  const fullId = String((opts && opts.message_id) || '').trim();
  const shortId = String((opts && opts.short_id) || '').trim();
  const textMatch = String((opts && opts.text_match) || '').replace(/\s+/g, ' ').trim().toLowerCase();
  const senderMatch = String((opts && opts.sender_match) || '').replace(/\s+/g, ' ').trim().toLowerCase();
  const candidates = __collectCandidateMessages();

  // 1. Exact data-message-id / data-id match
  if (fullId || shortId) {
    for (const el of candidates) {
      const nestedMid = el.querySelector ? (el.querySelector('[data-message-id]')?.getAttribute('data-message-id') || '') : '';
      const mid = (el.getAttribute('data-message-id') || el.getAttribute('data-id') || nestedMid || '').trim();
      if (!mid) continue;
      if (mid === fullId || (shortId && (mid === shortId || mid.endsWith('/' + shortId)))) {
        return { el, matchedBy: 'message_id', candidateCount: candidates.length };
      }
    }
  }

  // 2. Text (+ optional sender) match from latest to oldest
  if (textMatch) {
    const scored = [];
    candidates.forEach((el, idx) => {
      const scope = __findMessageReactionScope(el);
      const raw = ((el.innerText || el.textContent || '')).replace(/\s+/g, ' ').trim().toLowerCase();
      const scopeTxt = ((scope && (scope.innerText || scope.textContent)) || '').replace(/\s+/g, ' ').trim().toLowerCase();
      if (!raw && !scopeTxt) return;
      let score = 0;
      if (raw === textMatch) score = 100;
      else if (raw.includes(textMatch)) score = 80;
      else if (scopeTxt.includes(textMatch)) score = 60;
      else if (raw.length >= 12 && textMatch.includes(raw)) score = 40;
      if (!score) return;
      if (senderMatch && (raw.includes(senderMatch) || scopeTxt.includes(senderMatch))) {
        score += 15;
      }
      if (el.hasAttribute('data-message-id')) score += 5;
      scored.push({ el, score, idx, len: raw.length });
    });
    if (scored.length) {
      scored.sort((a, b) => (b.score - a.score) || (a.len - b.len) || (b.idx - a.idx));
      return { el: scored[0].el, matchedBy: 'text_match', candidateCount: candidates.length };
    }
  }

  return { el: null, matchedBy: '', candidateCount: candidates.length };
};

const __elementCenterCoords = (el) => {
  if (!el || !el.getBoundingClientRect) return null;
  const r = el.getBoundingClientRect();
  if (r.width <= 0 || r.height <= 0) return null;
  return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
};

const __normalizeAttachmentUrl = (raw) => {
  const s = String(raw || '').trim();
  if (!s || /^data:|^javascript:|^about:/i.test(s)) return '';
  try {
    return new URL(s, (typeof location !== 'undefined' && location.origin) || 'https://chat.google.com').href;
  } catch (e) {
    return s.startsWith('http://') || s.startsWith('https://') ? s : '';
  }
};

const __buildFullResAttachmentUrl = (url) => {
  const s = String(url || '').trim();
  if (!s) return '';
  if (!/lh3\.googleusercontent\.com\/(?:chat_attachment|p)\//i.test(s) && !/googleusercontent\.com\/chat_attachment\//i.test(s)) {
    return s;
  }
  const m = s.match(/^([^?#]+)(.*)$/);
  if (!m) return s;
  const base = m[1].replace(/=(?:[whs]\d+|d|rw|no)(?:-[A-Za-z0-9_]+)*$/i, '');
  return base + '=s0' + (m[2] || '');
};

const __inferImageContentType = (fileName) => {
  const low = String(fileName || '').trim().toLowerCase();
  if (low.endsWith('.png')) return 'image/png';
  if (low.endsWith('.jpg') || low.endsWith('.jpeg')) return 'image/jpeg';
  if (low.endsWith('.webp')) return 'image/webp';
  if (low.endsWith('.gif')) return 'image/gif';
  if (low.endsWith('.svg')) return 'image/svg+xml';
  return 'image/*';
};

const __extractAttachmentIdFromUrl = (url) => {
  const s = String(url || '');
  if (!s) return '';
  const pathM = s.match(/\/chat_attachment\/([^=?/#]+)/i);
  if (pathM) return pathM[1];
  const qM = s.match(/[?&](?:attid|attachment_id|id)=([^&]+)/i);
  if (qM) return qM[1];
  return '';
};

const __extractDriveFileIdFromUrl = (url) => {
  const s = String(url || '');
  if (!/drive\.google\.com|docs\.google\.com/i.test(s)) return '';
  const pathM = s.match(/\/d\/([A-Za-z0-9_-]{10,})/);
  if (pathM) return pathM[1];
  const qM = s.match(/[?&]id=([A-Za-z0-9_-]{10,})/);
  return qM ? qM[1] : '';
};

const __isIgnoredAttachmentNode = (node) => {
  if (!node) return true;
  if (__closestDeep(node, 'div.dIC9Jb, [aria-label*="reaction" i], [role="toolbar"]')) return true;
  if (__closestDeep(node, '[data-member-id], [data-hovercard-id], [data-avatar]')) return true;
  return false;
};

const __extractMessageAttachments = (el, scope) => {
  const roots = [];
  if (el && el.querySelectorAll) roots.push(el);
  if (scope && scope !== el && scope.querySelectorAll) roots.push(scope);
  if (!roots.length) return [];

  const out = [];
  const seenKeys = new Set();

  for (const root of roots) {
    const imgs = __queryAllDeep(
      root,
      'img[src*="chat_attachment"], img[src*="get_attachment_url"], img[src*="lh3.googleusercontent.com"], img[src*="googleusercontent.com"], img[data-attachment-id], img.HQLhSc, [aria-label*="attachment" i] img, [aria-label^="Image," i] img, [data-tooltip*="Download" i] img, [data-action="7"] img'
    );
    for (const im of imgs) {
      if (__isIgnoredAttachmentNode(im)) continue;
      const rawSrc = String(im.getAttribute('src') || im.currentSrc || '').trim();
      const url = __normalizeAttachmentUrl(rawSrc);
      if (!url) continue;
      const explicitId = String(
        im.getAttribute('data-attachment-id')
        || __closestDeep(im, '[data-attachment-id]')?.getAttribute('data-attachment-id')
        || ''
      ).trim();
      const attId = explicitId || __extractAttachmentIdFromUrl(url);
      const isStrongAttUrl = /chat_attachment|get_attachment_url/i.test(url) || Boolean(explicitId);
      if (!isStrongAttUrl && (/emoji|fonts\.gstatic\.com\/s\/e\//i.test(url) || im.hasAttribute('data-emoji'))) {
        continue;
      }
      if (!isStrongAttUrl && (/googleusercontent\.com\/(?:a|a-|ogw)\//i.test(url))) {
        continue;
      }
      if (!isStrongAttUrl && (/gstatic\.com\/|googleusercontent\.com\/proxy\//i.test(url))) {
        continue;
      }
      const w = Number(im.naturalWidth || im.getAttribute('width') || 0);
      const h = Number(im.naturalHeight || im.getAttribute('height') || 0);
      if (!isStrongAttUrl && w > 0 && w <= 24 && h > 0 && h <= 24) continue;

      const wrapLink = __closestDeep(im, 'a[href]');
      const linkUrl = wrapLink ? __normalizeAttachmentUrl(wrapLink.getAttribute('href')) : '';
      const dlUrl = (linkUrl && /chat_attachment|get_attachment_url/i.test(linkUrl))
        ? linkUrl
        : (__buildFullResAttachmentUrl(url) || url);
      const dedupKey = attId || dlUrl || url;
      if (!dedupKey || seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const alt = String(im.getAttribute('alt') || '').trim();
      const dataName = String(
        im.getAttribute('data-filename')
        || __closestDeep(im, '[data-filename]')?.getAttribute('data-filename')
        || ''
      ).trim();
      const rawAria = String(__closestDeep(im, '[aria-label]')?.getAttribute('aria-label') || '').trim();
      const cleanAria = rawAria.replace(/^Image,\s*/i, '').replace(/\.$/, '').trim();
      const label = dataName
        || (alt && !/^(image|uploaded image|attachment|screenshot)$/i.test(alt) ? alt : '')
        || (cleanAria && cleanAria.length <= 120 && !/reaction/i.test(cleanAria) ? cleanAria : '');
      const fileName = label || (attId ? ('image_' + attId.slice(0, 16) + '.png') : ('image_' + (out.length + 1) + '.png'));

      out.push({
        index: out.length,
        kind: 'image',
        name: fileName,
        content_name: fileName,
        content_type: __inferImageContentType(fileName),
        attachment_id: attId,
        drive_file_id: '',
        download_uri: dlUrl,
        thumbnail_uri: url || dlUrl,
        alt,
        width: w,
        height: h,
      });
    }

    const linkNodes = __queryAllDeep(
      root,
      'a[href*="chat_attachment"], a[href*="get_attachment_url"], a[href*="drive.google.com/"], a[href*="docs.google.com/"], [data-attachment-id]:not(img)'
    );
    for (const node of linkNodes) {
      if (__isIgnoredAttachmentNode(node)) continue;
      if (__queryAllDeep(node, 'img[src*="chat_attachment"], img[src*="get_attachment_url"], img[src*="lh3.googleusercontent.com/chat_attachment"]').length) {
        continue;
      }
      const href = node.tagName === 'A'
        ? __normalizeAttachmentUrl(node.getAttribute('href'))
        : __normalizeAttachmentUrl(node.getAttribute('data-download-url') || node.querySelector('a[href]')?.getAttribute('href') || '');
      const attId = String(node.getAttribute('data-attachment-id') || '').trim() || __extractAttachmentIdFromUrl(href);
      const driveId = __extractDriveFileIdFromUrl(href);
      const dedupKey = attId || driveId || href;
      if (!dedupKey || seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const label = String(
        node.getAttribute('data-filename')
        || node.getAttribute('aria-label')
        || node.innerText
        || node.textContent
        || ''
      ).replace(/\s+/g, ' ').trim();
      const fileName = label.slice(0, 160) || (driveId ? ('drive_' + driveId.slice(0, 16)) : ('attachment_' + (out.length + 1)));
      out.push({
        index: out.length,
        kind: driveId ? 'drive' : 'file',
        name: fileName,
        content_name: fileName,
        content_type: driveId ? 'application/vnd.google-apps' : 'application/octet-stream',
        attachment_id: attId,
        drive_file_id: driveId,
        download_uri: href,
        thumbnail_uri: '',
        alt: '',
        width: 0,
        height: 0,
      });
    }
  }
  return out;
};
"""


EXTRACT_WEB_MESSAGES_JS = (
    """(arg) => {\n"""
    + _SHARED_DOM_JS
    + r"""
  const maxCount = (typeof arg === 'number') ? arg : Number((arg && arg.maxCount) || 50);
  const targetSlug = (arg && typeof arg === 'object' && arg.targetSlug) ? String(arg.targetSlug).trim() : '';
  const nodes = __collectCandidateMessages(targetSlug);
  const out = [];
  const seen = new Set();
  for (const el of nodes.slice(-Math.max(1, maxCount))) {
    const nestedMid = el.querySelector ? (el.querySelector('[data-message-id]')?.getAttribute('data-message-id') || '') : '';
    const mid = (el.getAttribute('data-message-id') || el.getAttribute('data-id') || nestedMid || '').trim();
    const topicId = (
      el.getAttribute('data-topic-id')
      || el.closest('[data-topic-id]')?.getAttribute('data-topic-id')
      || ''
    ).trim();
    const creatorNode = el.querySelector('[data-creator-name], [data-name], [jsname="e1i8lb"], [jsname="BPrWId"], span[translate="no"]');
    const creatorAttr = (
      el.getAttribute('data-creator-name')
      || el.getAttribute('data-name')
      || (creatorNode && (creatorNode.getAttribute('data-creator-name') || creatorNode.getAttribute('data-name') || creatorNode.innerText))
      || ''
    ).trim();
    const tsNode = el.querySelector('[data-absolute-timestamp], [data-created-timestamp]');
    const tsAttr = (
      el.getAttribute('data-created-timestamp')
      || el.getAttribute('data-absolute-timestamp')
      || (el.querySelector('[data-absolute-timestamp]')?.getAttribute('data-absolute-timestamp'))
      || (el.querySelector('[data-created-timestamp]')?.getAttribute('data-created-timestamp'))
      || ''
    ).trim();
    const tsLabel = (tsNode && (tsNode.innerText || tsNode.textContent || '') || '').trim();
    const scope = __findMessageReactionScope(el);
    const attachments = __extractMessageAttachments(el, scope);
    const bodyEl = el.querySelector('[jsname="bgckF"]');
    const rawText = (el.innerText || '').trim();
    const cleanBody = bodyEl ? (bodyEl.innerText || '').trim() : '';
    if (!rawText && !cleanBody && !attachments.length) continue;
    const lines = rawText.split('\n').map(s => s.trim()).filter(Boolean);
    let sender = creatorAttr || (lines.length ? lines[0] : '') || 'Unknown';
    let body = cleanBody;
    if (!body && !bodyEl) {
      if (lines.length) {
        const bodyLines = lines.filter((ln, idx) => {
          if (creatorAttr && idx === 0 && ln === creatorAttr) return false;
          if (!creatorAttr && idx === 0) return false;
          if (tsLabel && ln === tsLabel) return false;
          if (attachments.length && ln === ',') return false;
          return true;
        });
        body = (bodyLines.join('\n') || (attachments.length ? '' : rawText)).trim();
      }
    }
    if (!body && !attachments.length) continue;
    const attSig = attachments.map(a => a.attachment_id || a.drive_file_id || a.download_uri || a.name).join(',');
    const dedupKey = mid || (sender + '|' + tsAttr + '|' + (body ? body.slice(0, 120) : ('att:' + attSig)));
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);

    const reactions = __extractReactionChipsWithNodes(scope).map(c => ({
      emoji: c.emoji,
      count: c.count,
      reacted_by_me: c.reacted_by_me,
      aria_label: c.aria_label,
      senders: [],
    }));

    out.push({
      message_id: mid,
      thread_id: topicId,
      sender_name: sender,
      text: body,
      create_time: tsAttr,
      reactions,
      attachments,
    });
  }
  return out;
}"""
)


_LIST_MESSAGE_REACTIONS_JS = (
    """(opts) => {\n"""
    + _SHARED_DOM_JS
    + r"""
  const match = __findTargetMessageElement(opts);
  if (!match.el) {
    return { found: false, candidateCount: match.candidateCount, reactions: [] };
  }
  const scope = __findMessageReactionScope(match.el);
  const chips = __extractReactionChipsWithNodes(scope).map(c => ({
    emoji: c.emoji,
    count: c.count,
    reacted_by_me: c.reacted_by_me,
    aria_label: c.aria_label,
    senders: [],
  }));
  const domMid = (match.el.getAttribute('data-message-id') || match.el.getAttribute('data-id') || '').trim();
  return {
    found: true,
    matchedBy: match.matchedBy,
    domMessageId: domMid,
    reactions: chips,
  };
}"""
)


_HOVER_AND_OPEN_PICKER_JS = (
    """(opts) => {\n"""
    + _SHARED_DOM_JS
    + r"""
  const match = __findTargetMessageElement(opts);
  if (!match.el) {
    return { found: false, candidateCount: match.candidateCount };
  }
  const el = match.el;
  const scope = __findMessageReactionScope(el);
  if (el.scrollIntoView) {
    try { el.scrollIntoView({ block: 'center', inline: 'nearest' }); } catch (e) {}
  }

  const chips = __extractReactionChipsWithNodes(scope);
  const targetCanon = __stripVs16((opts && opts.canonical) || '');
  const searchTerms = Array.isArray(opts && opts.search_terms) ? opts.search_terms.map(s => String(s).toLowerCase()) : [];

  const matchedChip = chips.find((c) => {
    if (targetCanon && c.canonical === targetCanon) return true;
    if (!targetCanon && searchTerms.length) {
      const hay = (c.emoji + ' ' + c.aria_label).toLowerCase();
      return searchTerms.some(t => t && hay.includes(t));
    }
    return false;
  });

  if (matchedChip) {
    if (matchedChip.reacted_by_me) {
      return {
        found: true,
        action: 'already_reacted',
        matchedBy: match.matchedBy,
        emoji: matchedChip.emoji,
        reactions: chips.map(c => ({
          emoji: c.emoji, count: c.count, reacted_by_me: c.reacted_by_me, aria_label: c.aria_label, senders: [],
        })),
      };
    }
    const coords = __elementCenterCoords(matchedChip.node);
    matchedChip.node.click();
    return {
      found: true,
      action: 'clicked_chip',
      matchedBy: match.matchedBy,
      emoji: matchedChip.emoji,
      coords,
    };
  }

  // Trigger hover states before looking for Add reaction button
  for (const target of [el, scope]) {
    if (!target || !target.dispatchEvent) continue;
    try {
      target.dispatchEvent(new MouseEvent('mouseenter', { bubbles: true }));
      target.dispatchEvent(new MouseEvent('mouseover', { bubbles: true }));
      target.dispatchEvent(new MouseEvent('mousemove', { bubbles: true }));
    } catch (e) {}
  }

  const addBtn = __findAddReactionBtn(scope) || __findAddReactionBtn(el);
  if (!addBtn) {
    return {
      found: true,
      action: 'no_add_button',
      matchedBy: match.matchedBy,
      scopeCoords: __elementCenterCoords(scope || el),
    };
  }

  const btnCoords = __elementCenterCoords(addBtn);
  addBtn.click();
  return {
    found: true,
    action: 'clicked_add_button',
    matchedBy: match.matchedBy,
    coords: btnCoords,
  };
}"""
)


_FIND_PICKER_AND_SELECT_EMOJI_JS = (
    """(opts) => {\n"""
    + _SHARED_DOM_JS
    + r"""
  const isVisible = (el) => {
    if (!el) return false;
    if (el.getBoundingClientRect) {
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return false;
    }
    return true;
  };

  const findPickerRoot = () => {
    const tpmPickers = Array.from(document.querySelectorAll('div.tPmVof')).filter(d => {
      if (!d.getBoundingClientRect) return false;
      const r = d.getBoundingClientRect();
      return r.width > 100 && r.height > 100;
    });
    if (tpmPickers.length) return tpmPickers[tpmPickers.length - 1];

    const dialogs = Array.from(document.querySelectorAll('[role="dialog"]')).filter(d => {
      const aria = (d.getAttribute('aria-label') || '').trim();
      if (/Audio Recording Dialog|^User list$/i.test(aria)) return false;
      return isVisible(d);
    });
    for (const d of dialogs) {
      const hasInput = Boolean(d.querySelector('input'));
      const btnCount = d.querySelectorAll('button, [role="button"], [role="menuitem"], [role="gridcell"], [role="option"]').length;
      if (hasInput || btnCount >= 3 || /emoji|reaction/i.test(d.getAttribute('aria-label') || '')) {
        return d;
      }
    }
    const namedPickers = Array.from(
      document.querySelectorAll('[data-emoji-picker], [aria-label*="Emoji" i], [aria-label*="Reaction" i]')
    ).filter(p => {
      const a = (p.getAttribute('aria-label') || '').trim();
      if (/^Add reaction$/i.test(a) || /^Show people who reacted/i.test(a) || /\breaction\./i.test(a)) return false;
      return isVisible(p) && p.querySelectorAll('button, [role="button"], [role="menuitem"], [role="gridcell"], [role="option"], input').length >= 2;
    });
    if (namedPickers.length) return namedPickers[namedPickers.length - 1];

    const searchInp = Array.from(document.querySelectorAll('input[aria-label*="Search" i], input[placeholder*="Search" i]')).find(i => {
      const a = (i.getAttribute('aria-label') || i.getAttribute('placeholder') || '').trim();
      if (/^Search chat$/i.test(a)) return false;
      return isVisible(i);
    });
    if (searchInp) {
      const parentDlg = searchInp.closest('div.tPmVof, [role="dialog"], [role="menu"], [role="listbox"], div');
      if (parentDlg) return parentDlg;
    }
    return null;
  };

  const picker = findPickerRoot();
  if (!picker) {
    return { pickerOpen: false };
  }

  const targetCanon = __stripVs16((opts && opts.canonical) || '');
  const searchTerms = Array.isArray(opts && opts.search_terms)
    ? opts.search_terms.map(s => String(s || '').trim().toLowerCase()).filter(Boolean)
    : [];

  const findEmojiButton = (root, allowNameFallback) => {
    const searchMenu = root.querySelector('[aria-label="Emoji search results"]');
    const searchRoot = (searchMenu && isVisible(searchMenu)) ? searchMenu : root;
    const rootRect = root.getBoundingClientRect ? root.getBoundingClientRect() : null;
    const rawItems = Array.from(
      searchRoot.querySelectorAll('button[role="menuitem"], [data-emoji], button, [role="button"], [role="gridcell"], [role="option"]')
    ).filter(b => {
      if (b.getAttribute('role') === 'tab') return false;
      const aria = (b.getAttribute('aria-label') || '').trim();
      if (/^Scroll to /i.test(aria) || /^Browse emoji/i.test(aria)) return false;
      if (!isVisible(b)) return false;
      if (b.getBoundingClientRect) {
        const br = b.getBoundingClientRect();
        if (br.bottom <= 2 || (window.innerHeight && br.top >= window.innerHeight - 2)) return false;
        if (rootRect && rootRect.height > 20 && (br.bottom <= rootRect.top + 2 || br.top >= rootRect.bottom - 2)) {
          return false;
        }
      }
      return true;
    });
    const items = rawItems;

    for (const b of items) {
      const aria = (b.getAttribute('aria-label') || '').trim();
      if (/clear|close|search|skin tone/i.test(aria) && !b.querySelector('img[alt]')) continue;
      const dataEmoji = __stripVs16(b.getAttribute('data-emoji') || '');
      const img = b.querySelector('img[alt], img[aria-label]');
      const imgAlt = __stripVs16((img && (img.getAttribute('alt') || img.getAttribute('aria-label'))) || '');
      const txt = __stripVs16((b.innerText || b.textContent || '').trim());
      if (targetCanon && (
        dataEmoji === targetCanon ||
        imgAlt === targetCanon ||
        txt === targetCanon ||
        __stripVs16(aria) === targetCanon ||
        (aria && __stripVs16(aria).includes(targetCanon))
      )) {
        const clickNode = b.matches('button, [role="menuitem"], [role="button"]')
          ? b
          : (b.querySelector('button, [role="menuitem"], [role="button"]') || b);
        return { btn: clickNode, emoji: imgAlt || dataEmoji || txt || aria };
      }
    }

    if (allowNameFallback && searchTerms.length) {
      for (const term of searchTerms) {
        for (const b of items) {
          const aria = (b.getAttribute('aria-label') || '').trim();
          const lowAria = aria.toLowerCase();
          if (!lowAria || /clear|close|search|skin tone/i.test(lowAria)) continue;
          if (lowAria.includes(term)) {
            const img = b.querySelector('img[alt], img[aria-label]');
            const imgAlt = ((img && (img.getAttribute('alt') || img.getAttribute('aria-label'))) || '').trim();
            const dataEmoji = (b.getAttribute('data-emoji') || '').trim();
            const txt = (b.innerText || b.textContent || '').trim();
            const clickNode = b.matches('button, [role="menuitem"], [role="button"]')
              ? b
              : (b.querySelector('button, [role="menuitem"], [role="button"]') || b);
            return { btn: clickNode, emoji: imgAlt || dataEmoji || txt || aria };
          }
        }
      }
    }
    return null;
  };

  // Phase 1: check direct visible emoji button (quick reaction bar or already-filtered grid)
  const allowFallback = Boolean(opts && opts.allow_name_fallback);
  const direct = findEmojiButton(picker, allowFallback);
  if (direct) {
    const coords = __elementCenterCoords(direct.btn);
    direct.btn.click();
    return {
      pickerOpen: true,
      selected: true,
      emoji: direct.emoji,
      coords,
    };
  }

  // Phase 2: type search term if provided and input exists
  const searchQuery = String((opts && opts.search_query) || '').trim();
  const searchInput = picker.querySelector('input[aria-label*="Search" i], input[placeholder*="Search" i], input[type="search"], input[type="text"]');
  const inputCoords = searchInput ? __elementCenterCoords(searchInput) : null;

  if (searchQuery && searchInput && opts && opts.js_fill_search) {
    searchInput.focus();
    const prevVal = String(searchInput.value || '');
    if (prevVal !== searchQuery) {
      try {
        searchInput.select && searchInput.select();
        document.execCommand('selectAll', false, null);
        const inserted = document.execCommand('insertText', false, searchQuery);
        if (!inserted) {
          searchInput.value = searchQuery;
          searchInput.dispatchEvent(new InputEvent('input', { bubbles: true, data: searchQuery, inputType: 'insertText' }));
        }
      } catch (e) {
        searchInput.value = searchQuery;
        searchInput.dispatchEvent(new Event('input', { bubbles: true }));
      }
      searchInput.dispatchEvent(new Event('change', { bubbles: true }));
    }
    return {
      pickerOpen: true,
      selected: false,
      searched: true,
      searchQuery,
      inputCoords,
    };
  }

  return {
    pickerOpen: true,
    selected: false,
    searched: false,
    hasInput: Boolean(searchInput),
    inputCoords,
  };
}"""
)


_DELETE_REACTION_CHIP_JS = (
    """(opts) => {\n"""
    + _SHARED_DOM_JS
    + r"""
  const match = __findTargetMessageElement(opts);
  if (!match.el) {
    return { found: false, candidateCount: match.candidateCount };
  }
  const scope = __findMessageReactionScope(match.el);
  if (match.el.scrollIntoView) {
    try { match.el.scrollIntoView({ block: 'center', inline: 'nearest' }); } catch (e) {}
  }
  const chips = __extractReactionChipsWithNodes(scope);
  const targetCanon = __stripVs16((opts && opts.canonical) || '');
  const searchTerms = Array.isArray(opts && opts.search_terms)
    ? opts.search_terms.map(s => String(s).toLowerCase())
    : [];

  const matched = chips.find((c) => {
    if (!c.reacted_by_me) return false;
    if (targetCanon) return c.canonical === targetCanon;
    if (searchTerms.length) {
      const hay = (c.emoji + ' ' + c.aria_label).toLowerCase();
      return searchTerms.some(t => t && hay.includes(t));
    }
    return true;
  });

  if (!matched) {
    return {
      found: true,
      status: 'not_reacted',
      matchedBy: match.matchedBy,
      reactions: chips.map(c => ({
        emoji: c.emoji, count: c.count, reacted_by_me: c.reacted_by_me, aria_label: c.aria_label, senders: [],
      })),
    };
  }

  const coords = __elementCenterCoords(matched.node);
  matched.node.click();
  return {
    found: true,
    status: 'clicked_chip',
    matchedBy: match.matchedBy,
    emoji: matched.emoji,
    coords,
  };
}"""
)


def _eval_js_maybe_gesture(page: Any, script_fn: str, arg: Any = None, *, use_gesture: bool = False) -> Any:
    """Evaluate a JS function expression, preferring CDP userGesture=True when requested and available."""
    has_cdp = hasattr(page, "client") and hasattr(page, "tab_id")
    if use_gesture and has_cdp:
        arg_json = json.dumps(arg) if arg is not None else "undefined"
        try:
            return eval_with_user_gesture(page, f"({script_fn})({arg_json})", timeout=15.0)
        except Exception:
            pass
    return page.evaluate(script_fn, arg)


def _dispatch_cdp_mouse_click(page: Any, coords: dict[str, Any] | None) -> bool:
    """Send trusted CDP mousePressed + mouseReleased events when coordinates and CDP are available."""
    if not coords or not (hasattr(page, "client") and hasattr(page, "tab_id")):
        return False
    cx = int(coords.get("x") or 0)
    cy = int(coords.get("y") or 0)
    if cx <= 0 or cy <= 0:
        return False
    try:
        for ev_type in ("mousePressed", "mouseReleased"):
            page.client.dispatch(
                "cdp.command",
                {
                    "tabId": page.tab_id,
                    "method": "Input.dispatchMouseEvent",
                    "params": {"type": ev_type, "x": cx, "y": cy, "button": "left", "clickCount": 1},
                },
                timeout=8.0,
            )
        return True
    except Exception:
        return False


def _dispatch_cdp_mouse_move(page: Any, coords: dict[str, Any] | None) -> bool:
    """Send trusted CDP mouseMoved event to trigger CSS :hover bars in Chromium."""
    if not coords or not (hasattr(page, "client") and hasattr(page, "tab_id")):
        return False
    cx = int(coords.get("x") or 0)
    cy = int(coords.get("y") or 0)
    if cx <= 0 or cy <= 0:
        return False
    try:
        page.client.dispatch(
            "cdp.command",
            {
                "tabId": page.tab_id,
                "method": "Input.dispatchMouseEvent",
                "params": {"type": "mouseMoved", "x": cx, "y": cy},
            },
            timeout=5.0,
        )
        return True
    except Exception:
        return False


def _build_match_opts(
    *,
    message_id: str = "",
    text_match: str = "",
    sender_match: str = "",
) -> dict[str, str]:
    mid = (message_id or "").strip()
    short_id = mid.split("/messages/", 1)[1] if "/messages/" in mid else mid
    return {
        "message_id": mid,
        "short_id": short_id,
        "text_match": (text_match or "").strip(),
        "sender_match": (sender_match or "").strip(),
    }


def _find_matching_chip(
    reactions: list[dict[str, Any]],
    emoji_info: dict[str, Any],
) -> dict[str, Any] | None:
    canon = str(emoji_info.get("canonical") or "")
    terms = [str(t).lower() for t in emoji_info.get("search_terms") or [] if t]
    for r in reactions:
        rcanon = strip_variation_selectors(str(r.get("emoji") or ""))
        if canon and rcanon == canon:
            return r
        if not canon and terms:
            hay = f"{r.get('emoji', '')} {r.get('aria_label', '')}".lower()
            if any(t in hay for t in terms):
                return r
    return None


def list_reactions_on_page(
    page: Any,
    *,
    message_id: str = "",
    text_match: str = "",
    sender_match: str = "",
) -> dict[str, Any]:
    """Read live reaction chips for a message in the active Google Chat web tab."""
    opts = _build_match_opts(message_id=message_id, text_match=text_match, sender_match=sender_match)
    res = page.evaluate(_LIST_MESSAGE_REACTIONS_JS, opts) or {}
    if not isinstance(res, dict) or not res.get("found"):
        raise LookupError(
            f"Target message {message_id or text_match!r} was not found in the active Google Chat space DOM."
        )
    reactions = [_normalize_chip_record(r) for r in (res.get("reactions") or []) if isinstance(r, dict)]
    return {
        "matched_by": str(res.get("matchedBy") or ""),
        "dom_message_id": str(res.get("domMessageId") or ""),
        "reactions": reactions,
    }


def _bring_tab_to_front_if_cdp(page: Any, *, allow_focus: bool = False) -> bool:
    """Bring Chrome tab to foreground only when explicitly allowed via opt-in or env var."""
    return bring_tab_to_front_if_allowed(page, allow_focus=allow_focus)


def _type_picker_search(page: Any, input_coords: dict[str, Any] | None, term: str) -> bool:
    """Focus and type a query into Google Chat's emoji search box via CDP Input.insertText."""
    if not (hasattr(page, "client") and hasattr(page, "tab_id")):
        return False
    try:
        focus_info = page.evaluate(
            """() => {
              const box = Array.from(document.querySelectorAll('div.tPmVof')).find(d => d.getBoundingClientRect().width > 100);
              const inp = box ? box.querySelector('input[aria-label*="Search" i], input[placeholder*="Search" i]') : null;
              if (!inp) return { ok: false, safeClick: false };
              inp.focus();
              inp.value = '';
              const r = inp.getBoundingClientRect();
              const cx = Math.round(r.left + r.width / 2);
              const cy = Math.round(r.top + r.height / 2);
              const hit = document.elementFromPoint(cx, cy);
              return {
                ok: document.activeElement === inp,
                safeClick: Boolean(box && hit && box.contains(hit)),
              };
            }"""
        ) or {}
        if not focus_info.get("ok"):
            if input_coords and focus_info.get("safeClick"):
                _dispatch_cdp_mouse_click(page, input_coords)
            else:
                return False
        page.client.dispatch(
            "cdp.command",
            {"tabId": page.tab_id, "method": "Input.insertText", "params": {"text": term}},
            timeout=5.0,
        )
        return True
    except Exception:
        return False


def add_reaction_on_page(
    page: Any,
    emoji: str,
    *,
    message_id: str = "",
    text_match: str = "",
    sender_match: str = "",
) -> dict[str, Any]:
    """Add an emoji reaction to a message in the active Google Chat web tab and verify it appears."""
    _bring_tab_to_front_if_cdp(page)
    emoji_info = resolve_emoji_query(emoji)
    match_opts = _build_match_opts(message_id=message_id, text_match=text_match, sender_match=sender_match)
    open_opts = {
        **match_opts,
        "canonical": emoji_info["canonical"],
        "search_terms": emoji_info["search_terms"],
    }

    step1 = _eval_js_maybe_gesture(page, _HOVER_AND_OPEN_PICKER_JS, open_opts, use_gesture=True) or {}
    if not isinstance(step1, dict) or not step1.get("found"):
        raise LookupError(
            f"Target message {message_id or text_match!r} was not found in the active Google Chat space DOM."
        )

    action = str(step1.get("action") or "")

    # 1. Already reacted
    if action == "already_reacted":
        reactions = [_normalize_chip_record(r) for r in (step1.get("reactions") or []) if isinstance(r, dict)]
        return {
            "status": "already_reacted",
            "emoji": str(step1.get("emoji") or emoji_info["emoji"]),
            "reacted_by_me": True,
            "reactions": reactions,
            "matched_by": str(step1.get("matchedBy") or ""),
        }

    # 2. Existing chip clicked to +1
    if action == "clicked_chip":
        chip_emoji = str(step1.get("emoji") or emoji_info["emoji"])
        chip_info = resolve_emoji_query(chip_emoji) if chip_emoji else emoji_info
        for attempt in range(6):
            page.wait_for_timeout(300)
            latest = list_reactions_on_page(
                page, message_id=message_id, text_match=text_match, sender_match=sender_match
            )
            hit = _find_matching_chip(latest["reactions"], chip_info)
            if hit and hit.get("reacted_by_me"):
                return {
                    "status": "reacted",
                    "method": "chip_click",
                    "emoji": hit["emoji"],
                    "reacted_by_me": True,
                    "reactions": latest["reactions"],
                    "matched_by": latest["matched_by"],
                }
            if attempt == 1:
                _dispatch_cdp_mouse_click(page, step1.get("coords"))
        raise RuntimeError(
            f"Clicked existing {chip_emoji!r} reaction chip, but Google Chat did not record your reaction."
        )

    # 3. Retry hover with trusted CDP mouseMoved if Add reaction button only mounts on real pointer hover
    if action == "no_add_button":
        if _dispatch_cdp_mouse_move(page, step1.get("scopeCoords")):
            page.wait_for_timeout(300)
            step1 = _eval_js_maybe_gesture(page, _HOVER_AND_OPEN_PICKER_JS, open_opts, use_gesture=True) or {}
            action = str(step1.get("action") or "")

    if action != "clicked_add_button":
        raise RuntimeError(
            "Could not locate the 'Add reaction' button for the target Google Chat message."
        )

    # 4. Wait for emoji picker dialog and select emoji
    picker_opened = False
    selected_emoji = ""
    clicked_btn_coords: dict[str, Any] | None = None
    picker_input_coords: dict[str, Any] | None = None
    search_terms = list(emoji_info["search_terms"]) or [emoji_info["raw"]]

    # First quick check without search (handles quick reaction strip & pre-loaded emojis)
    for wait_attempt in range(5):
        page.wait_for_timeout(250)
        res_direct = _eval_js_maybe_gesture(
            page,
            _FIND_PICKER_AND_SELECT_EMOJI_JS,
            {
                "canonical": emoji_info["canonical"],
                "search_terms": search_terms,
                "allow_name_fallback": not bool(emoji_info["canonical"]),
            },
            use_gesture=True,
        ) or {}
        if isinstance(res_direct, dict) and res_direct.get("pickerOpen"):
            picker_opened = True
            picker_input_coords = res_direct.get("inputCoords") or picker_input_coords
            if res_direct.get("selected"):
                selected_emoji = str(res_direct.get("emoji") or emoji_info["emoji"])
                clicked_btn_coords = res_direct.get("coords")
            break
        if wait_attempt == 1:
            if _bring_tab_to_front_if_cdp(page):
                page.wait_for_timeout(200)
            _eval_js_maybe_gesture(page, _HOVER_AND_OPEN_PICKER_JS, open_opts, use_gesture=True)
            _dispatch_cdp_mouse_click(page, step1.get("coords"))

    if not picker_opened:
        raise RuntimeError("Google Chat emoji picker dialog did not open after clicking 'Add reaction'.")

    # Search inside the picker if direct selection did not find the emoji
    if not selected_emoji:
        for term in search_terms:
            typed_cdp = _type_picker_search(page, picker_input_coords, term)
            if not typed_cdp:
                _eval_js_maybe_gesture(
                    page,
                    _FIND_PICKER_AND_SELECT_EMOJI_JS,
                    {
                        "canonical": emoji_info["canonical"],
                        "search_terms": search_terms,
                        "search_query": term,
                        "js_fill_search": True,
                        "allow_name_fallback": True,
                    },
                    use_gesture=True,
                )
            page.wait_for_timeout(500)
            pick_res = _eval_js_maybe_gesture(
                page,
                _FIND_PICKER_AND_SELECT_EMOJI_JS,
                {
                    "canonical": emoji_info["canonical"],
                    "search_terms": search_terms,
                    "allow_name_fallback": True,
                },
                use_gesture=True,
            ) or {}
            if isinstance(pick_res, dict) and pick_res.get("selected"):
                selected_emoji = str(pick_res.get("emoji") or emoji_info["emoji"])
                clicked_btn_coords = pick_res.get("coords")
                break

    if not selected_emoji:
        try:
            page.keyboard.press("Escape")
        except Exception:
            pass
        raise LookupError(f"Emoji {emoji_info['raw']!r} was not found in the Google Chat emoji picker.")

    verify_info = resolve_emoji_query(selected_emoji) if selected_emoji else emoji_info
    for verify_attempt in range(6):
        page.wait_for_timeout(300)
        latest = list_reactions_on_page(
            page, message_id=message_id, text_match=text_match, sender_match=sender_match
        )
        hit = _find_matching_chip(latest["reactions"], verify_info)
        if hit and hit.get("reacted_by_me"):
            return {
                "status": "reacted",
                "method": "emoji_picker",
                "emoji": hit["emoji"],
                "reacted_by_me": True,
                "reactions": latest["reactions"],
                "matched_by": latest["matched_by"],
            }
        if verify_attempt == 1:
            _dispatch_cdp_mouse_click(page, clicked_btn_coords)

    raise RuntimeError(
        f"Selected {selected_emoji or emoji_info['emoji']!r} in Google Chat emoji picker, "
        f"but the reaction chip did not appear on the target message."
    )


def delete_reaction_on_page(
    page: Any,
    emoji: str = "",
    *,
    message_id: str = "",
    text_match: str = "",
    sender_match: str = "",
) -> dict[str, Any]:
    """Remove the signed-in user's emoji reaction chip from a message in Google Chat web UI."""
    emoji_info = resolve_emoji_query(emoji) if (emoji or "").strip() else {
        "raw": "",
        "emoji": "",
        "unicode": "",
        "canonical": "",
        "search_terms": [],
    }
    match_opts = _build_match_opts(message_id=message_id, text_match=text_match, sender_match=sender_match)
    del_opts = {
        **match_opts,
        "canonical": emoji_info["canonical"],
        "search_terms": emoji_info["search_terms"],
    }

    res = _eval_js_maybe_gesture(page, _DELETE_REACTION_CHIP_JS, del_opts, use_gesture=True) or {}
    if not isinstance(res, dict) or not res.get("found"):
        raise LookupError(
            f"Target message {message_id or text_match!r} was not found in the active Google Chat space DOM."
        )

    if res.get("status") == "not_reacted":
        reactions = [_normalize_chip_record(r) for r in (res.get("reactions") or []) if isinstance(r, dict)]
        return {
            "status": "not_reacted",
            "emoji": emoji_info["emoji"] or emoji_info["raw"],
            "reacted_by_me": False,
            "reactions": reactions,
            "matched_by": str(res.get("matchedBy") or ""),
        }

    target_emoji = str(res.get("emoji") or emoji_info["emoji"] or "")
    verify_info = resolve_emoji_query(target_emoji) if target_emoji else emoji_info

    for attempt in range(6):
        page.wait_for_timeout(300)
        latest = list_reactions_on_page(
            page, message_id=message_id, text_match=text_match, sender_match=sender_match
        )
        hit = _find_matching_chip(latest["reactions"], verify_info)
        if not hit or not hit.get("reacted_by_me"):
            return {
                "status": "reaction_removed",
                "emoji": target_emoji or (hit["emoji"] if hit else ""),
                "reacted_by_me": False,
                "reactions": latest["reactions"],
                "matched_by": latest["matched_by"],
            }
        if attempt == 1:
            _dispatch_cdp_mouse_click(page, res.get("coords"))

    raise RuntimeError(
        f"Clicked {target_emoji!r} reaction chip to remove it, but the reaction remained active on the message."
    )
