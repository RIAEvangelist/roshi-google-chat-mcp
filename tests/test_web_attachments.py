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
