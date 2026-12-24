"""Tests for Web Mode attachment/image scraping, storage, privacy redaction, and downloads."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from gchat_mcp import auth, hosting, policy, reactions_web, server, vault, voice_web  # noqa: E402
from gchat_mcp.client import GoogleChatClient  # noqa: E402


def _make_env(tmp_path: Path) -> tuple[auth.AccountStore, policy.PrivacyPolicy, vault.ChatVault]:
    state_dir = tmp_path / "state"
    vault_dir = tmp_path / "vault"
    store = auth.AccountStore(state_dir=state_dir)
    pol = policy.PrivacyPolicy(path=state_dir / "privacy_policy.json")
    chat_vault = vault.ChatVault(vault_dir=vault_dir, policy=pol)
    return store, pol, chat_vault


def test_extract_web_messages_js_valid_syntax_and_extracts_image_only_and_excludes_avatars(
    tmp_path: Path,
) -> None:
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary unavailable")

    driver = tmp_path / "dom_eval.cjs"
    driver.write_text(
        r"""
const fs = require('fs');
const fnSrc = fs.readFileSync(process.argv[2], 'utf8');
const extractFn = eval(fnSrc);

function makeNode(opts) {
  const attrs = Object.assign({}, opts.attrs || {});
  const node = {
    tagName: (opts.tagName || 'DIV').toUpperCase(),
    innerText: opts.innerText || '',
    textContent: opts.textContent || opts.innerText || '',
    naturalWidth: opts.naturalWidth || 0,
    naturalHeight: opts.naturalHeight || 0,
    currentSrc: opts.currentSrc || (attrs.src || ''),
    children: [],
    parentElement: null,
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k); },
    getBoundingClientRect() { return opts.rect || { width: 800, height: 600, left: 0, top: 0 }; },
    matches(sel) {
      return sel.split(',').some(p => {
        const s = p.trim();
        if (s === 'img[data-emoji]') return node.tagName === 'IMG' && node.hasAttribute('data-emoji');
        if (s === '[data-attachment-id]:not(img)') return node.hasAttribute('data-attachment-id') && node.tagName !== 'IMG';
        return false;
      });
    },
    closest(sel) {
      let cur = node;
      while (cur) {
        const parts = sel.split(',').map(x => x.trim());
        for (const p of parts) {
          if (p === '[role="navigation"]' && cur.getAttribute('role') === 'navigation') return cur;
          if (p === 'a[href]' && cur.tagName === 'A' && cur.hasAttribute('href')) return cur;
          if (p === '[aria-label]' && cur.hasAttribute('aria-label')) return cur;
          if (p === '[data-member-id]' && cur.hasAttribute('data-member-id')) return cur;
          if (p === '[data-hovercard-id]' && cur.hasAttribute('data-hovercard-id')) return cur;
          if (p === 'div.dIC9Jb' && (cur.getAttribute('class') || '').includes('dIC9Jb')) return cur;
          if (p === '[aria-label*="reaction" i]' && /reaction/i.test(cur.getAttribute('aria-label') || '')) return cur;
          if (p === '[role="toolbar"]' && cur.getAttribute('role') === 'toolbar') return cur;
          if (p === '[data-topic-id]' && cur.hasAttribute('data-topic-id')) return cur;
          if (p === '[data-group-id]' && cur.hasAttribute('data-group-id')) return cur;
          if (p === '[data-attachment-id]' && cur.hasAttribute('data-attachment-id')) return cur;
          if (p === '[data-filename]' && cur.hasAttribute('data-filename')) return cur;
        }
        cur = cur.parentElement;
      }
      return null;
    },
    querySelectorAll(sel) {
      const out = [];
      const walk = (cur) => {
        for (const ch of cur.children) {
          if (_matchAny(ch, sel)) out.push(ch);
          walk(ch);
        }
      };
      walk(node);
      return out;
    },
    querySelector(sel) {
      return node.querySelectorAll(sel)[0] || null;
    },
  };
  for (const ch of opts.children || []) {
    ch.parentElement = node;
    node.children.push(ch);
  }
  return node;
}

function _matchSingle(n, s) {
  if (s === '[role="main"]') return n.getAttribute('role') === 'main';
  if (s === 'div[role="group"][data-id]') return n.tagName === 'DIV' && n.getAttribute('role') === 'group' && n.hasAttribute('data-id');
  if (s === '[data-message-id]') return n.hasAttribute('data-message-id');
  if (s === '[data-created-timestamp]') return n.hasAttribute('data-created-timestamp');
  if (s === '[data-absolute-timestamp]') return n.hasAttribute('data-absolute-timestamp');
  if (s === '[data-creator-name]') return n.hasAttribute('data-creator-name');
  if (s === '[jsname="bgckF"]') return n.getAttribute('jsname') === 'bgckF';
  if (s === 'img[src*="chat_attachment"]') return n.tagName === 'IMG' && (n.getAttribute('src') || '').includes('chat_attachment');
  if (s === 'a[href*="drive.google.com/"]') return n.tagName === 'A' && (n.getAttribute('href') || '').includes('drive.google.com/');
  if (s === 'div.dIC9Jb') return n.tagName === 'DIV' && (n.getAttribute('class') || '').includes('dIC9Jb');
  if (s === '[aria-label]') return n.hasAttribute('aria-label');
  return false;
}

function _matchAny(n, sel) {
  return sel.split(',').some(p => _matchSingle(n, p.trim()));
}

const avatarImg = makeNode({
  tagName: 'img',
  attrs: { src: 'https://lh3.googleusercontent.com/a/avatar123', alt: 'Roshi' },
  naturalWidth: 32,
  naturalHeight: 32,
});
const avatarWrap = makeNode({
  attrs: { 'data-member-id': 'u1' },
  children: [avatarImg],
});
const screenshotImg = makeNode({
  tagName: 'img',
  attrs: { src: 'https://chat.google.com/chat_attachment/ATT_SOC_999?sz=w1200', alt: 'Stream of consciousness screenshot' },
  naturalWidth: 1120,
  naturalHeight: 680,
});
const msgImgOnly = makeNode({
  tagName: 'div',
  attrs: {
    role: 'group',
    'data-id': 'spaces/AAQArJOD54w/messages/M_IMG_ONLY',
    'data-message-id': 'spaces/AAQArJOD54w/messages/M_IMG_ONLY',
    'data-topic-id': 'T1',
    'data-creator-name': 'Roshi',
    'data-created-timestamp': '1798007400000',
  },
  innerText: 'Roshi\n12:30 AM',
  children: [
    avatarWrap,
    makeNode({ attrs: { 'data-created-timestamp': '1798007400000' }, innerText: '12:30 AM' }),
    screenshotImg,
  ],
});
const driveLink = makeNode({
  tagName: 'a',
  attrs: { href: 'https://drive.google.com/file/d/1ABCDefGhIjKlMnOpQr/view', 'aria-label': 'Architecture Spec.pdf' },
  innerText: 'Architecture Spec.pdf',
});
const msgTextAndDrive = makeNode({
  tagName: 'div',
  attrs: {
    role: 'group',
    'data-id': 'spaces/AAQArJOD54w/messages/M_TEXT_DRIVE',
    'data-message-id': 'spaces/AAQArJOD54w/messages/M_TEXT_DRIVE',
    'data-topic-id': 'T1',
    'data-creator-name': 'Johanna',
    'data-created-timestamp': '1798007460000',
  },
  innerText: 'Johanna\nSee attached spec',
  children: [
    makeNode({ attrs: { jsname: 'bgckF' }, innerText: 'See attached spec' }),
    driveLink,
  ],
});

const mainPane = makeNode({
  attrs: { role: 'main', 'data-group-id': 'space/AAQArJOD54w' },
  children: [msgImgOnly, msgTextAndDrive],
});
global.location = { origin: 'https://chat.google.com' };
global.document = {
  querySelectorAll(sel) {
    return mainPane.querySelectorAll(sel).concat(_matchAny(mainPane, sel) ? [mainPane] : []);
  },
};

const result = extractFn({ maxCount: 20, targetSlug: 'AAQArJOD54w' });
process.stdout.write(JSON.stringify(result));
""",
        encoding="utf-8",
    )
    js_file = tmp_path / "extract.js"
    js_file.write_text(f"({reactions_web.EXTRACT_WEB_MESSAGES_JS})", encoding="utf-8")

    proc = subprocess.run(
        [node_bin, str(driver), str(js_file)],
        capture_output=True,
        text=True,
        check=True,
    )
    extracted = json.loads(proc.stdout)
    assert len(extracted) == 2

    img_msg = extracted[0]
    assert img_msg["message_id"] == "spaces/AAQArJOD54w/messages/M_IMG_ONLY"
    assert img_msg["text"] == ""
    assert len(img_msg["attachments"]) == 1
    att = img_msg["attachments"][0]
    assert att["attachment_id"] == "ATT_SOC_999"
    assert att["kind"] == "image"
    assert att["width"] == 1120 and att["height"] == 680
    assert "chat_attachment/ATT_SOC_999" in att["download_uri"]

    drive_msg = extracted[1]
    assert drive_msg["text"] == "See attached spec"
    assert len(drive_msg["attachments"]) == 1
    assert drive_msg["attachments"][0]["drive_file_id"] == "1ABCDefGhIjKlMnOpQr"
    assert drive_msg["attachments"][0]["kind"] == "drive"


def test_web_image_only_sync_download_and_extract_attachment_e2e(tmp_path: Path) -> None:
    store, pol, chat_vault = _make_env(tmp_path)
    prof = store.upsert_account(
        auth.AccountProfile(
            alias="kestrel_web",
            mode="web",
            email="roshiskestrel@gmail.com",
            extra={"auth_source": "twin_bridge", "browser": "chrome"},
        ),
        make_default=True,
    )
    store.save_cookies(
        prof,
        [{"name": "SAPISID", "value": "secret-sap", "domain": ".google.com", "path": "/", "secure": True}],
    )
    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/AAQArJOD54w", "display_name": "TWiN", "space_type": "SPACE"},
        account_email=prof.email,
    )

    fake_page = mock.MagicMock()
    fake_page.evaluate.return_value = [
        {
            "message_id": "",
            "thread_id": "T_SOC",
            "sender_name": "Roshi",
            "text": "",
            "create_time": "1798007400000",
            "reactions": [],
            "attachments": [
                {
                    "index": 0,
                    "kind": "image",
                    "name": "Stream of consciousness.png",
                    "content_name": "Stream of consciousness.png",
                    "content_type": "image/*",
                    "attachment_id": "ATT_SOC_1",
                    "drive_file_id": "",
                    "download_uri": "https://chat.google.com/chat_attachment/ATT_SOC_1?sz=w1600",
                    "thumbnail_uri": "https://chat.google.com/chat_attachment/ATT_SOC_1?sz=w800",
                    "alt": "Stream of consciousness",
                    "width": 1440,
                    "height": 900,
                }
            ],
        }
    ]
    extracted = GoogleChatClient._extract_web_messages(
        fake_page, prof, "spaces/AAQArJOD54w", "TWiN", limit=10
    )
    assert len(extracted) == 1
    assert extracted[0]["message_id"].startswith("spaces/AAQArJOD54w/messages/web_")
    assert extracted[0]["text"] == ""
    assert extracted[0]["attachments"][0]["attachment_id"] == "ATT_SOC_1"
    assert extracted[0]["attachments"][0]["source"] == "web_dom"

    png_bytes = b"\x89PNG\r\n\x1a\n" + (b"\x42" * 256)
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)

    # First get_messages with download_media=True downloads and vaults the screenshot
    with (
        mock.patch.object(server, "store", store),
        mock.patch.object(server, "vault", chat_vault),
        mock.patch.object(server, "client", client),
        mock.patch.object(client, "fetch_messages_live", return_value=extracted),
        mock.patch("gchat_mcp.client.download_authenticated_url", return_value=(png_bytes, "image/png")) as mock_dl,
    ):
        res = server.get_messages(
            space="spaces/AAQArJOD54w",
            account=prof.alias,
            source="live",
            has_media=True,
            download_media=True,
        )
        assert res["count"] == 1
        att = res["messages"][0]["attachments"][0]
        assert att["content_type"] == "image/png"
        assert Path(att["local_path"]).read_bytes() == png_bytes
        assert len(att["sha256"]) == 64
        mock_dl.assert_called_once()

        # Re-syncing metadata-only preserves existing local_path & sha256!
        fresh_no_dl = GoogleChatClient._extract_web_messages(
            fake_page, prof, "spaces/AAQArJOD54w", "TWiN", limit=10
        )
        with mock.patch.object(client, "fetch_messages_live", return_value=fresh_no_dl):
            res2 = server.get_messages(
                space="spaces/AAQArJOD54w",
                account=prof.alias,
                source="live",
                download_media=False,
            )
        assert res2["messages"][0]["attachments"][0]["local_path"] == att["local_path"]

        # extract_attachment works directly in Web Mode (even before cached) -> copies to output_path
        chat_vault.get_attachment_record  # sanity
        out_copy = tmp_path / "exported_soc.png"
        ext_res = server.extract_attachment(
            message_id=extracted[0]["message_id"],
            attachment_index=0,
            account=prof.alias,
            output_path=str(out_copy),
        )
        assert ext_res["path"] == str(out_copy.resolve())
        assert out_copy.read_bytes() == png_bytes

        # Test extract_attachment when file is NOT yet cached (calls download_web_attachment directly)
        Path(att["local_path"]).unlink()
        ext_res2 = server.extract_attachment(
            message_id=extracted[0]["message_id"],
            attachment_index=0,
            account=prof.alias,
            output_path=str(tmp_path / "reextracted.png"),
        )
        assert Path(ext_res2["path"]).read_bytes() == png_bytes


def test_web_attachment_privacy_redaction_and_html_rejection(tmp_path: Path) -> None:
    store, pol, chat_vault = _make_env(tmp_path)
    pol.enable_redaction_preset("email")
    pol.set_block_media_on_redacted(True)

    prof = store.upsert_account(
        auth.AccountProfile(alias="priv_web", mode="web", email="user@example.com"),
        make_default=True,
    )
    store.save_cookies(prof, [{"name": "SAPISID", "value": "x", "domain": ".google.com", "path": "/"}])
    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/PRIV1", "display_name": "Priv"},
        account_email=prof.email,
    )
    msg = {
        "account": prof.alias,
        "space_id": "spaces/PRIV1",
        "space_name": "Priv",
        "message_id": "spaces/PRIV1/messages/m_secret",
        "thread_id": "",
        "sender_name": "Sender",
        "create_time": "2026-12-23T00:00:00Z",
        "create_time_ms": 1798000000000,
        "text": "",
        "formatted_text": "",
        "reactions": [],
        "attachments": [
            {
                "index": 0,
                "kind": "image",
                "name": "private.png",
                "content_name": "private.png",
                "content_type": "image/*",
                "download_uri": "https://chat.google.com/chat_attachment/SECRET1",
                "alt": "Contains private@secret.org screenshot",
                "source": "web_dom",
            }
        ],
    }

    red_msg, count = pol.redact_message(msg)
    assert count >= 1
    assert "private@secret.org" not in red_msg["attachments"][0]["alt"]
    assert red_msg["attachments"][0]["blockedByRedaction"] is True

    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)
    with (
        mock.patch.object(client, "fetch_messages_live", return_value=[msg]),
        mock.patch("gchat_mcp.client.download_authenticated_url") as mock_dl,
    ):
        synced = client.sync_space("spaces/PRIV1", account=prof.alias, download_media=True)
        assert synced["media_saved"] == 0
        mock_dl.assert_not_called()

    # Reject text/html login redirect page in download_authenticated_url
    fake_resp = mock.MagicMock()
    fake_resp.read.return_value = b"<html>Sign in</html>"
    fake_resp.headers = {"Content-Type": "text/html; charset=utf-8"}
    fake_resp.__enter__.return_value = fake_resp
    fake_resp.__exit__.return_value = False
    fake_opener = mock.MagicMock()
    fake_opener.open.return_value = fake_resp

    with mock.patch("gchat_mcp.voice_web.urllib.request.build_opener", return_value=fake_opener):
        with pytest.raises(RuntimeError, match="HTML"):
            voice_web.download_authenticated_url(
                "https://chat.google.com/chat_attachment/ABC",
                [{"name": "SAPISID", "value": "x", "domain": ".google.com", "path": "/"}],
            )


def test_web_send_message_rejects_local_attachments_and_daemon_proxy_downloads(tmp_path: Path) -> None:
    store, pol, chat_vault = _make_env(tmp_path)
    prof = store.upsert_account(
        auth.AccountProfile(alias="web_s", mode="web", email="kestrel@example.com"),
        make_default=True,
    )
    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/S1", "display_name": "S1"},
        account_email=prof.email,
    )
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)
    sample = tmp_path / "shot.png"
    sample.write_bytes(b"PNG")
    with pytest.raises(NotImplementedError):
        client.send_message("spaces/S1", "hi", account=prof.alias, attachments=[str(sample)], dry_run=False)

    # Daemon bridge proxy download_web_attachment_raw path
    blob = b"\x89PNG\r\n\x1a\n12345"
    b64 = base64.b64encode(blob).decode("ascii")
    with mock.patch.object(
        client,
        "_try_daemon_bridge_execute",
        return_value=(True, {"b64": b64, "content_type": "image/png", "extension": ".png"}),
    ):
        prof_live = store.upsert_account(
            auth.AccountProfile(
                alias="web_tb",
                mode="web",
                email="kestrel@example.com",
                extra={"auth_source": "twin_bridge", "browser": "chrome"},
            )
        )
        got_bytes, got_ct, got_ext = client.download_web_attachment(
            {"download_uri": "https://chat.google.com/chat_attachment/X1", "name": "shot"},
            account=prof_live.alias,
        )
        assert got_bytes == blob
        assert got_ct == "image/png"
        assert got_ext == ".png"


def test_extract_web_messages_js_handles_lh3_inline_shadow_dom_and_ignores_proxy_icons(
    tmp_path: Path,
) -> None:
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary unavailable")

    driver = tmp_path / "dom_lh3_eval.cjs"
    driver.write_text(
        r"""
const fs = require('fs');
const fnSrc = fs.readFileSync(process.argv[2], 'utf8');
const extractFn = eval(fnSrc);

function _matchSingle(n, s) {
  if (s === '*') return true;
  if (s === '[role="main"]') return n.getAttribute('role') === 'main';
  if (s === 'div[role="group"][data-id]') return n.tagName === 'DIV' && n.getAttribute('role') === 'group' && n.hasAttribute('data-id');
  if (s === '[data-message-id]') return n.hasAttribute('data-message-id');
  if (s === '[data-created-timestamp]') return n.hasAttribute('data-created-timestamp');
  if (s === '[data-absolute-timestamp]') return n.hasAttribute('data-absolute-timestamp');
  if (s === '[data-creator-name]') return n.hasAttribute('data-creator-name');
  if (s === '[jsname="bgckF"]') return n.getAttribute('jsname') === 'bgckF';
  if (s === 'img[src*="chat_attachment"]') return n.tagName === 'IMG' && (n.getAttribute('src') || '').includes('chat_attachment');
  if (s === 'img[src*="lh3.googleusercontent.com"]') return n.tagName === 'IMG' && (n.getAttribute('src') || '').includes('lh3.googleusercontent.com');
  if (s === 'img[src*="googleusercontent.com"]') return n.tagName === 'IMG' && (n.getAttribute('src') || '').includes('googleusercontent.com');
  if (s === 'img.HQLhSc') return n.tagName === 'IMG' && (n.getAttribute('class') || '').split(/\s+/).includes('HQLhSc');
  if (s === '[aria-label^="Image," i] img') return n.tagName === 'IMG' && /^Image,/i.test(n.closest('[aria-label]')?.getAttribute('aria-label') || '');
  if (s === '[data-action="7"] img') return n.tagName === 'IMG' && Boolean(n.closest('[data-action="7"]'));
  if (s === 'div.dIC9Jb') return n.tagName === 'DIV' && (n.getAttribute('class') || '').includes('dIC9Jb');
  if (s === '[aria-label]') return n.hasAttribute('aria-label');
  return false;
}

function _matchAny(n, sel) {
  return sel.split(',').some(p => _matchSingle(n, p.trim()));
}

function makeNode(opts) {
  const attrs = Object.assign({}, opts.attrs || {});
  const node = {
    tagName: (opts.tagName || 'DIV').toUpperCase(),
    innerText: opts.innerText || '',
    textContent: opts.textContent || opts.innerText || '',
    naturalWidth: opts.naturalWidth || 0,
    naturalHeight: opts.naturalHeight || 0,
    currentSrc: opts.currentSrc || (attrs.src || ''),
    children: [],
    parentElement: null,
    shadowRoot: null,
    _rootHost: null,
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k); },
    getBoundingClientRect() { return opts.rect || { width: 800, height: 600, left: 0, top: 0 }; },
    getRootNode() { return node._rootHost ? { host: node._rootHost } : global.document; },
    matches(sel) { return _matchAny(node, sel); },
    closest(sel) {
      let cur = node;
      while (cur) {
        const parts = sel.split(',').map(x => x.trim());
        for (const p of parts) {
          if (p === '[role="navigation"]' && cur.getAttribute('role') === 'navigation') return cur;
          if (p === 'a[href]' && cur.tagName === 'A' && cur.hasAttribute('href')) return cur;
          if (p === '[aria-label]' && cur.hasAttribute('aria-label')) return cur;
          if (p === '[data-action="7"]' && cur.getAttribute('data-action') === '7') return cur;
          if (p === '[data-member-id]' && cur.hasAttribute('data-member-id')) return cur;
          if (p === '[data-hovercard-id]' && cur.hasAttribute('data-hovercard-id')) return cur;
          if (p === 'div.dIC9Jb' && (cur.getAttribute('class') || '').includes('dIC9Jb')) return cur;
          if (p === '[aria-label*="reaction" i]' && /reaction/i.test(cur.getAttribute('aria-label') || '')) return cur;
          if (p === '[role="toolbar"]' && cur.getAttribute('role') === 'toolbar') return cur;
          if (p === '[data-topic-id]' && cur.hasAttribute('data-topic-id')) return cur;
          if (p === '[data-group-id]' && cur.hasAttribute('data-group-id')) return cur;
          if (p === '[data-attachment-id]' && cur.hasAttribute('data-attachment-id')) return cur;
          if (p === '[data-filename]' && cur.hasAttribute('data-filename')) return cur;
        }
        cur = cur.parentElement;
      }
      return null;
    },
    querySelectorAll(sel) {
      const out = [];
      const walk = (cur) => {
        for (const ch of cur.children) {
          if (_matchAny(ch, sel)) out.push(ch);
          walk(ch);
        }
      };
      walk(node);
      return out;
    },
    querySelector(sel) { return node.querySelectorAll(sel)[0] || null; },
  };
  for (const ch of opts.children || []) {
    ch.parentElement = node;
    node.children.push(ch);
  }
  if (opts.shadowChildren) {
    const sr = makeNode({ tagName: 'SHADOW', children: opts.shadowChildren });
    const markHost = (cur) => {
      for (const c of cur.children) {
        c._rootHost = node;
        markHost(c);
      }
    };
    markHost(sr);
    sr.host = node;
    node.shadowRoot = sr;
  }
  return node;
}

// 1. Real Google Chat pasted inline screenshot (<img class="HQLhSc" src="https://lh3.googleusercontent.com/chat_attachment/...=w512" alt="image.png">)
const inlineBtn = makeNode({
  attrs: { role: 'button', 'data-action': '7', 'aria-label': 'Image, image.png.' },
  children: [
    makeNode({
      tagName: 'img',
      attrs: {
        class: 'HQLhSc',
        src: 'https://lh3.googleusercontent.com/chat_attachment/AP1Ws4JZ_HaXr_Token=w512',
        alt: 'image.png',
      },
      naturalWidth: 512,
      naturalHeight: 377,
    }),
  ],
});
const msgInline = makeNode({
  tagName: 'div',
  attrs: {
    role: 'group',
    'data-id': 'HaXr-qhdtQU',
    'data-topic-id': 'HaXr-qhdtQU',
    'data-creator-name': 'Johanna Zollmann (JZ)',
    'data-created-timestamp': '1798123153890',
  },
  innerText: 'Johanna Zollmann (JZ)\n,\n18 min\n,\nwhat is this?? not acceptable ux\n,\n18 min\n,',
  children: [
    makeNode({ attrs: { jsname: 'bgckF' }, innerText: 'what is this?? not acceptable ux' }),
    inlineBtn,
  ],
});

// 2. Shadow DOM pasted image-only message (with comma separator lines in innerText + ignored shadow avatar)
const shadowHost = makeNode({
  tagName: 'gchat-media-card',
  shadowChildren: [
    makeNode({
      tagName: 'div',
      attrs: { 'aria-label': 'Image, pasted_diag.webp.' },
      children: [
        makeNode({
          tagName: 'img',
          attrs: {
            src: 'https://lh3.googleusercontent.com/chat_attachment/SHADOW_TOKEN_99=w800-h600',
            alt: '',
          },
          naturalWidth: 800,
          naturalHeight: 600,
        }),
      ],
    }),
    makeNode({
      attrs: { 'data-member-id': 'u9' },
      children: [
        makeNode({
          tagName: 'img',
          attrs: { src: 'https://lh3.googleusercontent.com/a-/avatar_shadow=s88' },
          naturalWidth: 88,
          naturalHeight: 88,
        }),
      ],
    }),
  ],
});
const msgShadowImgOnly = makeNode({
  tagName: 'div',
  attrs: {
    role: 'group',
    'data-id': 'MSG_SHADOW_ONLY',
    'data-topic-id': 'T_SHAD',
    'data-creator-name': 'Roshi',
    'data-created-timestamp': '1798123200000',
  },
  innerText: 'Roshi\n,\n5 min\n,\n5 min\n,',
  children: [
    makeNode({ attrs: { 'data-created-timestamp': '1798123200000' }, innerText: '5 min' }),
    shadowHost,
  ],
});

// 3. Message with link-preview proxy icon (must NOT be treated as attachment)
const msgLinkPreviewOnly = makeNode({
  tagName: 'div',
  attrs: {
    role: 'group',
    'data-id': 'MSG_PROXY_ONLY',
    'data-topic-id': 'T_PROXY',
    'data-creator-name': 'Kit',
    'data-created-timestamp': '1798123250000',
  },
  innerText: 'Kit\nCheck this repo',
  children: [
    makeNode({ attrs: { jsname: 'bgckF' }, innerText: 'Check this repo' }),
    makeNode({
      tagName: 'img',
      attrs: { src: 'https://lh3.googleusercontent.com/proxy/SOME_LINK_FAVICON=s88-w88-h88-c-k-no' },
      naturalWidth: 88,
      naturalHeight: 88,
    }),
  ],
});

const mainPane = makeNode({
  attrs: { role: 'main', 'data-group-id': 'space/AAQArJOD54w' },
  children: [msgInline, msgShadowImgOnly, msgLinkPreviewOnly],
});
global.location = { origin: 'https://chat.google.com' };
global.document = {
  querySelectorAll(sel) {
    return mainPane.querySelectorAll(sel).concat(_matchAny(mainPane, sel) ? [mainPane] : []);
  },
};

const result = extractFn({ maxCount: 20, targetSlug: 'AAQArJOD54w' });
process.stdout.write(JSON.stringify(result));
""",
        encoding="utf-8",
    )
    js_file = tmp_path / "extract_lh3.js"
    js_file.write_text(f"({reactions_web.EXTRACT_WEB_MESSAGES_JS})", encoding="utf-8")

    proc = subprocess.run(
        [node_bin, str(driver), str(js_file)],
        capture_output=True,
        text=True,
        check=True,
    )
    extracted = json.loads(proc.stdout)
    assert len(extracted) == 3

    m0 = extracted[0]
    assert m0["message_id"] == "HaXr-qhdtQU"
    assert m0["text"] == "what is this?? not acceptable ux"
    assert len(m0["attachments"]) == 1
    att0 = m0["attachments"][0]
    assert att0["attachment_id"] == "AP1Ws4JZ_HaXr_Token"
    assert att0["name"] == "image.png"
    assert att0["content_type"] == "image/png"
    assert att0["download_uri"] == "https://lh3.googleusercontent.com/chat_attachment/AP1Ws4JZ_HaXr_Token=s0"
    assert att0["thumbnail_uri"] == "https://lh3.googleusercontent.com/chat_attachment/AP1Ws4JZ_HaXr_Token=w512"
    assert att0["width"] == 512 and att0["height"] == 377

    m1 = extracted[1]
    assert m1["message_id"] == "MSG_SHADOW_ONLY"
    assert m1["text"] == ""
    assert len(m1["attachments"]) == 1
    att1 = m1["attachments"][0]
    assert att1["attachment_id"] == "SHADOW_TOKEN_99"
    assert att1["name"] == "pasted_diag.webp"
    assert att1["content_type"] == "image/webp"
    assert att1["download_uri"] == "https://lh3.googleusercontent.com/chat_attachment/SHADOW_TOKEN_99=s0"
    assert att1["thumbnail_uri"] == "https://lh3.googleusercontent.com/chat_attachment/SHADOW_TOKEN_99=w800-h600"

    m2 = extracted[2]
    assert m2["message_id"] == "MSG_PROXY_ONLY"
    assert m2["attachments"] == []


def test_web_attachment_candidate_urls_fallback_and_short_id_extract(tmp_path: Path) -> None:
    cands = GoogleChatClient._candidate_web_attachment_urls(
        {
            "download_uri": "https://lh3.googleusercontent.com/chat_attachment/TOK_A=w512",
            "thumbnail_uri": "https://lh3.googleusercontent.com/chat_attachment/TOK_A=w512",
        }
    )
    assert cands == [
        "https://lh3.googleusercontent.com/chat_attachment/TOK_A=s0",
        "https://lh3.googleusercontent.com/chat_attachment/TOK_A=w512",
    ]

    store, pol, chat_vault = _make_env(tmp_path)
    prof = store.upsert_account(
        auth.AccountProfile(alias="web_fb", mode="web", email="kit@example.com"),
        make_default=True,
    )
    store.save_cookies(prof, [{"name": "SAPISID", "value": "x", "domain": ".google.com", "path": "/"}])
    chat_vault.upsert_space(
        prof.alias,
        {"space_id": "spaces/AAQArJOD54w", "display_name": "TWiN"},
        account_email=prof.email,
    )
    # Seed 550 older messages to ensure extract_attachment finds messages beyond limit=500 AND by short ID
    for i in range(520):
        chat_vault.upsert_message(
            prof.alias,
            {
                "space_id": "spaces/AAQArJOD54w",
                "message_id": f"spaces/AAQArJOD54w/messages/older_{i}",
                "sender_name": "User",
                "create_time_ms": 1798000000000 + i,
                "text": f"msg {i}",
                "attachments": [],
            },
        )
    chat_vault.upsert_message(
        prof.alias,
        {
            "space_id": "spaces/AAQArJOD54w",
            "message_id": "spaces/AAQArJOD54w/messages/HaXr-qhdtQU",
            "sender_name": "JZ",
            "create_time_ms": 1797999999000,
            "text": "what is this??",
            "attachments": [
                {
                    "index": 0,
                    "kind": "image",
                    "name": "image.png",
                    "content_name": "image.png",
                    "content_type": "image/*",
                    "attachment_id": "TOK_A",
                    "download_uri": "https://lh3.googleusercontent.com/chat_attachment/TOK_A=s0",
                    "thumbnail_uri": "https://lh3.googleusercontent.com/chat_attachment/TOK_A=w512",
                    "source": "web_dom",
                }
            ],
        },
    )

    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)
    png_bytes = b"\x89PNG\r\n\x1a\n" + (b"\x77" * 64)

    def _fail_s0_then_ok(url: str, cookies: list[dict[str, Any]], **_kw: Any) -> tuple[bytes, str]:
        if url.endswith("=s0"):
            raise RuntimeError("HTTP 400 on =s0")
        return png_bytes, "image/png"

    with (
        mock.patch.object(server, "store", store),
        mock.patch.object(server, "vault", chat_vault),
        mock.patch.object(server, "client", client),
        mock.patch("gchat_mcp.client.download_authenticated_url", side_effect=_fail_s0_then_ok) as mock_dl,
    ):
        out_path = tmp_path / "jz_shot.png"
        ext_res = server.extract_attachment(
            message_id="HaXr-qhdtQU",
            attachment_index=0,
            account=prof.alias,
            output_path=str(out_path),
        )
        assert ext_res["message_id"] == "spaces/AAQArJOD54w/messages/HaXr-qhdtQU"
        assert ext_res["content_type"] == "image/png"
        assert out_path.read_bytes() == png_bytes
        assert mock_dl.call_count == 2
        assert mock_dl.call_args_list[0].args[0].endswith("=s0")
        assert mock_dl.call_args_list[1].args[0].endswith("=w512")


def test_web_attachment_browser_fetch_fallback_when_urllib_fails(tmp_path: Path) -> None:
    store, pol, chat_vault = _make_env(tmp_path)
    prof = store.upsert_account(
        auth.AccountProfile(alias="web_fetch_fb", mode="web", email="kit@example.com"),
        make_default=True,
    )
    client = GoogleChatClient(store=store, policy=pol, vault=chat_vault, allow_daemon_proxy=False)
    png_bytes = b"\x89PNG\r\n\x1a\n" + (b"\x99" * 32)
    b64 = base64.b64encode(png_bytes).decode("ascii")

    fake_page = mock.MagicMock()
    fake_page.evaluate.return_value = {"ok": True, "content_type": "image/png", "b64": b64}
    fake_ctx = mock.MagicMock()

    def _fake_run_web_page(_prof: Any, op: Any, **_kw: Any) -> Any:
        return op(fake_ctx, fake_page, "twin_bridge")

    with (
        mock.patch.object(client, "_ensure_chat_loaded"),
        mock.patch.object(client, "_collect_web_attachment_cookies", return_value=[{"name": "SAPISID", "value": "x", "domain": ".google.com"}]),
        mock.patch.object(client, "_persist_context_cookies"),
        mock.patch.object(client, "_run_web_page", side_effect=_fake_run_web_page),
        mock.patch("gchat_mcp.client.download_authenticated_url", side_effect=RuntimeError("HTTP 400")),
    ):
        blob, ctype, ext = client.download_web_attachment(
            {
                "download_uri": "https://lh3.googleusercontent.com/chat_attachment/TOK_B=s0",
                "thumbnail_uri": "https://lh3.googleusercontent.com/chat_attachment/TOK_B=w512",
                "name": "image.png",
            },
            account=prof.alias,
        )
        assert blob == png_bytes
        assert ctype == "image/png"
        assert ext == ".png"
        fake_page.evaluate.assert_called_once()
