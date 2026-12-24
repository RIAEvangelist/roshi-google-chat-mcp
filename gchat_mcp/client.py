"""Unified Google Chat client supporting REST API v1, zero-GCP Web Sessions, and Incoming Webhooks.

Handles:
- Spaces & DMs (`list_spaces`, `get_space`, `find_dm`, `create_space`, `list_members`)
- Messages & Threads (`list_messages`, `get_message`, `send_message`, `update_message`, `delete_message`)
- Interactive Cards v2 (`send_card_message`)
- Reactions (`list_reactions`, `add_reaction`, `delete_reaction`)
- Media Attachments (`upload_attachment`, `download_attachment`)
- Read State (`get_read_state`, `update_read_state`)
- Incoming Webhooks (`send_webhook_message`)
- Sync to local SHA-256 SQLite FTS5 vault with non-destructive edit/delete preservation
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, TypeVar

import httpx

from .auth import (
    CHAT_WEB_ORIGIN,
    DEFAULT_STATE_DIR,
    SAPISID_COOKIE_NAMES,
    AccountProfile,
    AccountStore,
    _resolve_active_dashboard_port,
    detect_system_browser_channel,
    get_valid_bearer_token,
    mask_webhook_url,
    refresh_web_session,
    resolve_account_hint,
)
from .browser_bridge import LiveBrowserUnavailableError, PersistentCDPBridge
from .fast_probe import (
    EXTRACT_SPACE_TAIL_JS,
    SIDEBAR_PROBE_JS,
    build_sidebar_probe_specs,
    compute_delta_hash,
    default_probe_snapshot_path,
    load_probe_snapshots,
    plan_spaces_to_scan,
    save_probe_snapshots,
)
from .mentions_web import (
    compose_message_with_native_mentions,
    normalize_web_markdown_bold,
    strip_mention_brackets,
)
from .policy import PrivacyPolicy
from .reactions_web import (
    EXTRACT_WEB_MESSAGES_JS,
    _normalize_chip_record,
    add_reaction_on_page,
    delete_reaction_on_page,
    list_reactions_on_page,
    resolve_emoji_query,
)
from .vault import (
    GENERIC_WEB_SPACE_LABELS,
    ChatVault,
    is_excluded_space_display_name,
    now_iso,
    parse_rfc3339_to_ms,
)
from .voice_web import (
    CHECK_COMPOSE_CLEARED_JS,
    CLICK_SEND_BUTTON_JS,
    build_clipboard_paste_js,
    build_send_match_anchors,
    capture_and_download_voice_on_page,
    dispatch_trusted_web_send,
    download_authenticated_url,
    infer_media_extension,
    poll_compose_cleared,
    poll_sent_message_confirmed,
    prepare_voice_audio_payload,
    send_native_voice_on_page,
    snapshot_tail_messages,
    synthesize_speech_for_voice_message,
)

CHAT_API_BASE = "https://chat.googleapis.com/v1"
CHAT_UPLOAD_BASE = "https://chat.googleapis.com/upload/v1"

_T = TypeVar("_T")


class WebSessionExpiredError(PermissionError):
    """Raised when a Google Chat web-mode browser session is signed out or missing SAPISID cookies."""

    def __init__(self, message: str = "", *, from_live_browser: bool = False) -> None:
        super().__init__(message)
        self.from_live_browser = bool(from_live_browser)


def normalize_space_resource(space_id: str) -> str:
    s = space_id.strip()
    if s.startswith("spaces/"):
        return s
    return f"spaces/{s}"


def normalize_rest_space(raw: dict[str, Any]) -> dict[str, Any]:
    name = str(raw.get("name") or "")
    display = str(raw.get("displayName") or name)
    stype = str(raw.get("spaceType") or raw.get("type") or "SPACE")
    threading = str(raw.get("spaceThreadingState") or "")
    return {
        "space_id": name,
        "display_name": display,
        "space_type": stype,
        "single_user_bot_dm": bool(raw.get("singleUserBotDm", False)),
        "threaded": threading != "UNTHREADED_MESSAGES",
        "external_user_allowed": bool(raw.get("externalUserAllowed", False)),
        "space_uri": str(raw.get("spaceUri") or ""),
        "raw": raw,
    }


def normalize_rest_message(
    raw: dict[str, Any],
    *,
    account: str,
    account_email: str = "",
    space_name: str = "",
) -> dict[str, Any]:
    msg_name = str(raw.get("name") or "")
    space_obj = raw.get("space") or {}
    space_id = str(space_obj.get("name") or "")
    if not space_id and "/messages/" in msg_name:
        space_id = msg_name.split("/messages/", 1)[0]
    thread_obj = raw.get("thread") or {}
    thread_id = str(thread_obj.get("name") or thread_obj.get("threadKey") or "")

    sender = raw.get("sender") or {}
    sender_id = str(sender.get("name") or "")
    sender_name = str(sender.get("displayName") or sender_id or "Unknown")
    sender_email = str(sender.get("email") or "")
    sender_type = str(sender.get("type") or "HUMAN")
    is_outgoing = bool(
        account_email and sender_email and sender_email.lower() == account_email.lower()
    )

    create_time = str(raw.get("createTime") or "")
    ts_ms = parse_rfc3339_to_ms(create_time)
    last_update_time = str(raw.get("lastUpdateTime") or "")
    text = str(raw.get("text") or raw.get("argumentText") or "")
    formatted_text = str(raw.get("formattedText") or text)

    mentions: list[dict[str, Any]] = []
    for ann in raw.get("annotations") or []:
        if isinstance(ann, dict) and ann.get("type") == "USER_MENTION":
            um = ann.get("userMention") or {}
            user = um.get("user") or {}
            mentions.append(
                {
                    "type": str(um.get("type") or "MENTION"),
                    "user_id": str(user.get("name") or ""),
                    "display_name": str(user.get("displayName") or ""),
                    "email": str(user.get("email") or ""),
                }
            )

    reactions: list[dict[str, Any]] = []
    for rs in raw.get("emojiReactionSummaries") or []:
        if isinstance(rs, dict):
            emoji = rs.get("emoji") or {}
            reactions.append(
                {
                    "emoji": str(emoji.get("unicode") or (emoji.get("customEmoji") or {}).get("emojiName") or ""),
                    "count": int(rs.get("reactionCount") or 1),
                }
            )

    attachments: list[dict[str, Any]] = []
    for idx, att in enumerate(raw.get("attachment") or []):
        if not isinstance(att, dict):
            continue
        ref = att.get("attachmentDataRef") or {}
        drive = att.get("driveDataRef") or {}
        attachments.append(
            {
                "index": idx,
                "name": str(att.get("contentName") or att.get("name") or f"attachment_{idx}"),
                "content_name": str(att.get("contentName") or ""),
                "content_type": str(att.get("contentType") or ""),
                "resource_name": str(ref.get("resourceName") or ""),
                "drive_file_id": str(drive.get("driveFileId") or ""),
                "download_uri": str(att.get("downloadUri") or ""),
                "thumbnail_uri": str(att.get("thumbnailUri") or ""),
                "source": str(att.get("source") or ""),
            }
        )

    return {
        "account": account,
        "account_email": account_email,
        "space_id": space_id,
        "space_name": space_name or space_id,
        "message_id": msg_name,
        "thread_id": thread_id,
        "sender_id": sender_id,
        "sender_name": sender_name,
        "sender_email": sender_email,
        "sender_type": sender_type,
        "is_outgoing": is_outgoing,
        "create_time": create_time,
        "create_time_ms": ts_ms,
        "last_update_time": last_update_time,
        "text": text,
        "formatted_text": formatted_text,
        "mentions": mentions,
        "reactions": reactions,
        "attachments": attachments,
        "cards": raw.get("cardsV2") or [],
    }


def build_card_v2(
    *,
    title: str,
    subtitle: str = "",
    body_text: str = "",
    key_values: list[dict[str, str]] | None = None,
    buttons: list[dict[str, str]] | None = None,
    card_id: str = "roshi-card",
) -> list[dict[str, Any]]:
    """Build a clean Google Chat `cardsV2` payload from simple structured inputs."""
    widgets: list[dict[str, Any]] = []
    if body_text:
        widgets.append({"textParagraph": {"text": body_text}})
    for kv in key_values or []:
        widgets.append(
            {
                "decoratedText": {
                    "topLabel": str(kv.get("label") or ""),
                    "text": str(kv.get("value") or ""),
                    "wrapText": True,
                }
            }
        )
    if buttons:
        btn_list = []
        for b in buttons:
            url = str(b.get("url") or "").strip()
            if not url:
                continue
            btn_list.append(
                {
                    "text": str(b.get("text") or "Open"),
                    "onClick": {"openLink": {"url": url}},
                }
            )
        if btn_list:
            widgets.append({"buttonList": {"buttons": btn_list}})

    return [
        {
            "cardId": card_id,
            "card": {
                "header": {
                    "title": title,
                    **({"subtitle": subtitle} if subtitle else {}),
                },
                "sections": [{"widgets": widgets}] if widgets else [],
            },
        }
    ]


class GoogleChatClient:
    """Unified multi-account Google Chat client (REST API v1 + Web Session + Incoming Webhooks)."""

    def __init__(
        self,
        store: AccountStore,
        policy: PrivacyPolicy,
        vault: ChatVault,
        *,
        http_client_factory: Callable[[], httpx.Client] | None = None,
        cdp_bridge: PersistentCDPBridge | None = None,
        allow_daemon_proxy: bool = True,
    ) -> None:
        self.store = store
        self.policy = policy
        self.vault = vault
        self._http_client_factory = http_client_factory
        self._cdp_bridge = cdp_bridge
        self._local_bridge: PersistentCDPBridge | None = None
        self._allow_daemon_proxy = bool(allow_daemon_proxy)

    @staticmethod
    def _is_live_web_profile(profile: AccountProfile) -> bool:
        extra = profile.extra if isinstance(profile.extra, dict) else {}
        return str(extra.get("auth_source") or "").strip() != "isolated_profile"

    @staticmethod
    def _saved_browser_for(profile: AccountProfile) -> str:
        extra = profile.extra if isinstance(profile.extra, dict) else {}
        return str(extra.get("browser") or "chrome").strip() or "chrome"

    @staticmethod
    def _saved_chrome_profile_for(profile: AccountProfile) -> str | None:
        extra = profile.extra if isinstance(profile.extra, dict) else {}
        val = str(extra.get("chrome_profile_directory") or "").strip()
        return val or None

    @staticmethod
    def _account_hint_for(profile: AccountProfile) -> str | None:
        return resolve_account_hint(profile)

    @staticmethod
    def _web_url(profile: AccountProfile) -> str:
        return f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/"

    def _get_persistent_bridge(self) -> PersistentCDPBridge:
        if self._cdp_bridge is not None:
            return self._cdp_bridge
        if self._local_bridge is None:
            self._local_bridge = PersistentCDPBridge(state_dir=self.store.state_dir)
        return self._local_bridge

    def _try_daemon_bridge_execute(
        self,
        op: str,
        payload: dict[str, Any],
        *,
        timeout: float = 180.0,
    ) -> tuple[bool, Any]:
        """Route live-browser web ops through the Default-desktop daemon's persistent bridge when running."""
        if self._cdp_bridge is not None or not self._allow_daemon_proxy:
            return False, None
        sdir = self.store.state_dir
        if sdir != DEFAULT_STATE_DIR and not (sdir / "hosting.json").is_file():
            return False, None
        port = _resolve_active_dashboard_port(sdir)
        url = f"http://127.0.0.1:{port}/api/v1/bridge/execute"
        body = json.dumps({"op": op, **payload}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw) if raw.strip() else {}
                return True, data.get("result")
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(raw)
                msg = str(err_obj.get("error") or raw)
                err_type = str(err_obj.get("error_type") or "")
            except Exception:
                msg = raw or str(exc)
                err_type = ""
            if err_type == "WebSessionExpiredError":
                raise WebSessionExpiredError(msg, from_live_browser=True) from exc
            if err_type == "LookupError":
                raise LookupError(msg) from exc
            if exc.code == 404 and not err_type:
                return False, None
            if exc.code == 403 or err_type == "PermissionError":
                raise PermissionError(msg) from exc
            if exc.code == 400 or err_type == "ValueError":
                raise ValueError(msg) from exc
            if exc.code == 408 or err_type == "TimeoutError":
                raise TimeoutError(msg) from exc
            raise RuntimeError(msg) from exc
        except (urllib.error.URLError, OSError):
            return False, None

    def _run_web_page(
        self,
        profile: AccountProfile,
        callback: Callable[[Any, Any, str], _T],
        *,
        target_url: str | None = None,
        status_text: str = "Agent Active",
        allow_fresh_tab_retry: bool = False,
    ) -> _T:
        """Execute `callback(context, page, transport)` via TWiN's Bridge -> Live Chrome CDP -> headless fallback."""
        home_url = target_url or self._web_url(profile)
        if self._is_live_web_profile(profile):
            bridge = self._get_persistent_bridge()
            try:
                return bridge.run_on_live_tab(
                    self._saved_browser_for(profile),
                    callback,
                    target_url=home_url,
                    status_text=status_text,
                    keep_watching_badge=True,
                    profile_directory=self._saved_chrome_profile_for(profile),
                    account_hint=self._account_hint_for(profile),
                    allow_fresh_tab_retry=allow_fresh_tab_retry,
                )
            except LiveBrowserUnavailableError:
                pass

        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            context = self._open_web_context(p, profile, headless=True)
            try:
                page = context.pages[0] if context.pages else context.new_page()
                return callback(context, page, "isolated_profile")
            finally:
                context.close()

    def _http_client(self, timeout: float = 30.0) -> httpx.Client:
        if self._http_client_factory is not None:
            return self._http_client_factory()
        return httpx.Client(timeout=timeout)

    def _auth_headers(self, profile: AccountProfile) -> dict[str, str]:
        token = get_valid_bearer_token(self.store, profile)
        return {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }

    def _rest_request(
        self,
        profile: AccountProfile,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        base_url: str = CHAT_API_BASE,
    ) -> dict[str, Any]:
        url = f"{base_url}/{path.lstrip('/')}"
        headers = self._auth_headers(profile)
        with self._http_client() as client:
            resp = client.request(method, url, params=params, json=json_body, headers=headers)
            if resp.status_code >= 400:
                detail = resp.text[:400]
                raise RuntimeError(f"Google Chat API {method} {path} failed (HTTP {resp.status_code}): {detail}")
            if not resp.content:
                return {}
            return resp.json()

    # ------------------------------------------------------------------
    # Spaces & Members
    # ------------------------------------------------------------------

    def list_spaces(
        self,
        *,
        account: str | None = None,
        search: str | None = None,
        space_type: str | None = None,
        page_size: int = 100,
        fetch_all: bool = True,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        if self.policy.is_account_ignored(profile.alias, profile.email):
            raise PermissionError(f"Account {profile.alias!r} is blocked by local privacy ignore policy.")

        if profile.mode == "web":
            spaces = self._web_list_spaces(profile)
        else:
            spaces = []
            page_token = None
            params: dict[str, Any] = {"pageSize": min(1000, max(1, int(page_size)))}
            if space_type:
                params["filter"] = f'spaceType = "{space_type.strip().upper()}"'
            while True:
                if page_token:
                    params["pageToken"] = page_token
                data = self._rest_request(profile, "GET", "spaces", params=params)
                for raw in data.get("spaces") or []:
                    spaces.append(normalize_rest_space(raw))
                page_token = data.get("nextPageToken")
                if not fetch_all or not page_token:
                    break

        q = (search or "").strip().lower()
        filtered: list[dict[str, Any]] = []
        for sp in spaces:
            if self.policy.is_space_ignored(sp):
                continue
            self.vault.upsert_space(profile.alias, sp, account_email=profile.email)
            red_name = self.policy.redact_text(sp["display_name"])
            if q and q not in red_name.lower() and q not in sp["space_id"].lower():
                continue
            filtered.append(
                {
                    "account": profile.alias,
                    "space_id": sp["space_id"],
                    "display_name": red_name,
                    "space_type": sp["space_type"],
                    "threaded": sp.get("threaded", True),
                    "external_user_allowed": sp.get("external_user_allowed", False),
                }
            )
        return {"account": profile.alias, "mode": profile.mode, "count": len(filtered), "spaces": filtered}

    def get_space(self, space: str, *, account: str | None = None) -> dict[str, Any]:
        profile = self.store.get_account(account)
        resolved = self._resolve_space_id(profile, space)
        self.policy.ensure_space_allowed(resolved, account=profile.alias)
        if profile.mode == "web":
            sp = self.vault.resolve_space(resolved, account=profile.alias)
            if not sp:
                raise LookupError(f"Space {space!r} not found in web vault cache. Run `list_spaces` first.")
            return {
                "account": profile.alias,
                "space_id": sp["space_id"],
                "display_name": self.policy.redact_text(sp["display_name"]),
                "space_type": sp["space_type"],
                "threaded": bool(sp["threaded"]),
            }
        raw = self._rest_request(profile, "GET", normalize_space_resource(resolved))
        sp = normalize_rest_space(raw)
        self.policy.ensure_space_allowed(sp, account=profile.alias)
        self.vault.upsert_space(profile.alias, sp, account_email=profile.email)
        sp["display_name"] = self.policy.redact_text(sp["display_name"])
        sp.pop("raw", None)
        return {"account": profile.alias, **sp}

    def find_dm(self, user_email_or_id: str, *, account: str | None = None) -> dict[str, Any]:
        profile = self.store.get_account(account)
        if self.policy.is_sender_ignored([user_email_or_id]):
            raise PermissionError(f"DM lookup blocked by local privacy ignore policy for {user_email_or_id!r}.")
        if profile.mode == "web":
            raise NotImplementedError("`find_dm` requires OAuth / Service Account mode; use `list_spaces(search=...)` in web mode.")
        name_param = user_email_or_id if user_email_or_id.startswith("users/") else f"users/{user_email_or_id}"
        raw = self._rest_request(profile, "GET", "spaces:findDirectMessage", params={"name": name_param})
        sp = normalize_rest_space(raw)
        self.policy.ensure_space_allowed(sp, account=profile.alias)
        self.vault.upsert_space(profile.alias, sp, account_email=profile.email)
        sp["display_name"] = self.policy.redact_text(sp["display_name"])
        sp.pop("raw", None)
        return {"account": profile.alias, **sp}

    def create_space(
        self,
        display_name: str,
        *,
        account: str | None = None,
        space_type: str = "SPACE",
        member_emails: list[str] | None = None,
        external_user_allowed: bool = False,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        self.policy.ensure_space_allowed(display_name, account=profile.alias, is_send=True)
        for email in member_emails or []:
            if self.policy.is_sender_ignored([email]):
                raise PermissionError(f"Cannot invite ignored user {email!r}.")

        body: dict[str, Any] = {
            "space": {
                "spaceType": space_type.strip().upper(),
                "displayName": display_name.strip(),
                "externalUserAllowed": bool(external_user_allowed),
            }
        }
        if member_emails:
            body["memberships"] = [
                {"member": {"name": f"users/{e.strip()}", "type": "HUMAN"}}
                for e in member_emails
                if e.strip()
            ]
        if dry_run:
            return {
                "dry_run": True,
                "account": profile.alias,
                "endpoint": "spaces:setup" if member_emails else "spaces",
                "payload": body if member_emails else body["space"],
            }
        if profile.mode == "web":
            raise NotImplementedError("Creating spaces is supported in `oauth` or `service_account` mode.")
        if member_emails:
            raw = self._rest_request(profile, "POST", "spaces:setup", json_body=body)
        else:
            raw = self._rest_request(profile, "POST", "spaces", json_body=body["space"])
        sp = normalize_rest_space(raw)
        self.vault.upsert_space(profile.alias, sp, account_email=profile.email)
        sp.pop("raw", None)
        return {"dry_run": False, "account": profile.alias, **sp}

    def list_members(self, space: str, *, account: str | None = None) -> dict[str, Any]:
        profile = self.store.get_account(account)
        space_id = self._resolve_space_id(profile, space)
        self.policy.ensure_space_allowed(space_id, account=profile.alias)
        if profile.mode == "web":
            cached = self.vault.list_members(space_id, account=profile.alias)
            return {"account": profile.alias, "space_id": space_id, "source": "vault", "members": cached}

        members: list[dict[str, Any]] = []
        page_token = None
        while True:
            params: dict[str, Any] = {"pageSize": 100}
            if page_token:
                params["pageToken"] = page_token
            data = self._rest_request(
                profile, "GET", f"{normalize_space_resource(space_id)}/members", params=params
            )
            for item in data.get("memberships") or []:
                mem = item.get("member") or {}
                entry = {
                    "member_id": str(mem.get("name") or item.get("name") or ""),
                    "display_name": str(mem.get("displayName") or ""),
                    "email": str(mem.get("email") or ""),
                    "role": str(item.get("role") or ""),
                    "member_type": str(mem.get("type") or "HUMAN"),
                }
                if not self.policy.is_sender_ignored([entry["display_name"], entry["email"], entry["member_id"]]):
                    members.append(entry)
            page_token = data.get("nextPageToken")
            if not page_token:
                break

        self.vault.upsert_members(profile.alias, space_id, members)
        redacted = [
            {
                **m,
                "display_name": self.policy.redact_text(m["display_name"]),
                "email": self.policy.redact_text(m["email"]),
            }
            for m in members
        ]
        return {"account": profile.alias, "space_id": space_id, "count": len(redacted), "members": redacted}

    # ------------------------------------------------------------------
    # Messages, Threads & Sync
    # ------------------------------------------------------------------

    def fetch_messages_live(
        self,
        space: str,
        *,
        account: str | None = None,
        thread_id: str | None = None,
        since_rfc3339: str | None = None,
        until_rfc3339: str | None = None,
        page_size: int = 100,
        max_messages: int = 500,
        ascending: bool = False,
    ) -> list[dict[str, Any]]:
        profile = self.store.get_account(account)
        space_id = self._resolve_space_id(profile, space)
        sp_meta = self.vault.resolve_space(space_id, account=profile.alias)
        space_name = sp_meta["display_name"] if sp_meta else space_id
        self.policy.ensure_space_allowed(sp_meta or space_id, account=profile.alias)

        if profile.mode == "web":
            return self._web_fetch_messages(profile, space_id, space_name, limit=max_messages)

        filters: list[str] = []
        if since_rfc3339:
            filters.append(f'createTime > "{since_rfc3339}"')
        if until_rfc3339:
            filters.append(f'createTime < "{until_rfc3339}"')
        if thread_id:
            filters.append(f"thread.name = {thread_id}")

        params: dict[str, Any] = {
            "pageSize": min(1000, max(1, int(page_size))),
            "orderBy": "createTime asc" if ascending else "createTime desc",
        }
        if filters:
            params["filter"] = " AND ".join(filters)

        out: list[dict[str, Any]] = []
        page_token = None
        while len(out) < max_messages:
            if page_token:
                params["pageToken"] = page_token
            data = self._rest_request(
                profile,
                "GET",
                f"{normalize_space_resource(space_id)}/messages",
                params=params,
            )
            for raw in data.get("messages") or []:
                norm = normalize_rest_message(
                    raw,
                    account=profile.alias,
                    account_email=profile.email,
                    space_name=space_name,
                )
                out.append(norm)
                if len(out) >= max_messages:
                    break
            page_token = data.get("nextPageToken")
            if not page_token:
                break
        return out

    def sync_space(
        self,
        space: str,
        *,
        account: str | None = None,
        max_messages: int | None = None,
        download_media: bool = True,
        detect_remote_deletions: bool = True,
    ) -> dict[str, Any]:
        """Incrementally sync a Google Chat space into the SHA-256 SQLite FTS5 vault."""
        from .config_store import get_effective_int

        profile = self.store.get_account(account)
        effective_max = (
            int(max_messages)
            if max_messages is not None
            else get_effective_int(
                "sync_max_messages",
                state_dir=self.store.state_dir,
                account=profile.alias,
                default=500,
            )
        )
        space_id = self._resolve_space_id(profile, space)
        sp_meta = self.vault.resolve_space(space_id, account=profile.alias)
        self.policy.ensure_space_allowed(sp_meta or space_id, account=profile.alias)

        raw_msgs = self.fetch_messages_live(space_id, account=profile.alias, max_messages=effective_max)
        added = 0
        edited = 0
        omitted = 0
        media_saved = 0
        live_ids: set[str] = set()
        min_ts: int | None = None
        max_ts: int = 0

        for m in raw_msgs:
            if self.policy.is_message_ignored(m):
                omitted += 1
                continue
            live_ids.add(m["message_id"])
            if m["create_time_ms"]:
                min_ts = m["create_time_ms"] if min_ts is None else min(min_ts, m["create_time_ms"])
                if int(m["create_time_ms"]) > max_ts:
                    max_ts = int(m["create_time_ms"])

            media_saved += self._hydrate_or_download_attachments(
                profile,
                m,
                download_media=download_media,
            )

            res = self.vault.upsert_message(profile.alias, m, account_email=profile.email)
            if res["status"] == "added":
                added += 1
            elif res["status"] == "edited":
                edited += 1

        deleted_preserved: list[dict[str, Any]] = []
        if detect_remote_deletions and live_ids:
            deleted_preserved = self.vault.mark_deleted_remotely(
                profile.alias, space_id, live_ids, window_min_ms=min_ts
            )

        # Refresh space read state in OAuth / env Bearer token mode, and ALWAYS advance last_synced_at
        synced_at = now_iso()
        if profile.mode in ("oauth", "env"):
            try:
                rs = self.get_read_state(space_id, account=profile.alias)
                if rs.get("last_read_ms"):
                    self.vault.upsert_space(
                        profile.alias,
                        {
                            "space_id": space_id,
                            "display_name": sp_meta["display_name"] if sp_meta else space_id,
                            "last_read_ms": rs["last_read_ms"],
                            "last_message_ms": max_ts,
                        },
                        account_email=profile.email,
                    )
            except Exception:
                pass
        self.vault.touch_space_synced(
            profile.alias,
            space_id,
            account_email=profile.email,
            display_name=sp_meta["display_name"] if sp_meta else space_id,
            last_message_ms=max_ts,
            synced_at=synced_at,
        )

        return {
            "account": profile.alias,
            "space_id": space_id,
            "fetched": len(raw_msgs),
            "added": added,
            "edited": edited,
            "ignored_omitted": omitted,
            "media_saved": media_saved,
            "deleted_remotely_preserved": len(deleted_preserved),
            "synced_at": synced_at,
        }

    def fast_probe_spaces(
        self,
        *,
        account: str | None = None,
        hot_spaces: list[str] | tuple[str, ...] = (),
        force_all: bool = False,
        max_spaces: int = 30,
        max_messages_per_space: int = 30,
        sync_changed_only: bool = True,
        download_media: bool = False,
        snapshot_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Run a fast sidebar unread-first + hot-space delta probe for an account.

        In web mode, probes the Google Chat sidebar in ONE JS evaluation, skips dormant spaces
        with no unread signal when a warm snapshot exists, skips full message extraction when
        a room's normalized tail hash is unchanged, and falls back to a full sweep whenever
        `force_all=True`, the sidebar is unavailable, or unmapped unread badges appear.
        Returns an Emissary-compatible probe payload (`status`, `new_activity`, `any_changed`,
        `synced_spaces`, `checked_spaces`, `skipped_spaces`, `unseen_incoming`, `errors`).
        """
        t0 = time.monotonic()
        profile = self.store.get_account(account)
        if self.policy.is_account_ignored(profile.alias, profile.email):
            raise PermissionError(f"Account {profile.alias!r} is blocked by local privacy ignore policy.")

        if profile.mode == "web":
            return self._web_fast_probe_account(
                profile,
                hot_spaces=list(hot_spaces or ()),
                force_all=force_all,
                max_spaces=max_spaces,
                max_messages_per_space=max_messages_per_space,
                sync_changed_only=sync_changed_only,
                download_media=download_media,
                snapshot_path=snapshot_path,
            )

        listed = self.list_spaces(account=profile.alias, fetch_all=True)
        hot_set = {normalize_space_resource(str(s)).lower() for s in hot_spaces if str(s).strip()}
        hot_names = {str(s).strip().lower() for s in hot_spaces if str(s).strip()}
        targets = []
        skipped = []
        for sp in listed["spaces"]:
            sid = str(sp.get("space_id") or "")
            dname = str(sp.get("display_name") or "").lower()
            if force_all or not hot_set or sid.lower() in hot_set or dname in hot_names:
                targets.append(sp)
            else:
                skipped.append(sid)

        synced_spaces: list[dict[str, Any]] = []
        changed_spaces: list[str] = []
        errors: list[dict[str, Any]] = []
        for sp in targets[: max(1, int(max_spaces))]:
            sid = str(sp.get("space_id") or "")
            try:
                res = self.sync_space(
                    sid,
                    account=profile.alias,
                    max_messages=max_messages_per_space,
                    download_media=download_media,
                )
                synced_spaces.append(
                    {
                        "space_id": sid,
                        "label": str(sp.get("display_name") or sid),
                        "fetched": int(res.get("fetched") or 0),
                        "added": int(res.get("added") or 0),
                        "edited": int(res.get("edited") or 0),
                        "synced_at": str(res.get("synced_at") or ""),
                    }
                )
                if int(res.get("added") or 0) > 0 or int(res.get("edited") or 0) > 0:
                    changed_spaces.append(sid)
            except Exception as exc:
                errors.append({"space_id": sid, "error": str(exc)})

        elapsed = round(time.monotonic() - t0, 2)
        return {
            "status": "ok" if (synced_spaces or not errors) else "error",
            "account": profile.alias,
            "mode": profile.mode,
            "checked_at": now_iso(),
            "elapsed_seconds": elapsed,
            "sidebar_probe": {"full_sweep": bool(force_all or not hot_set), "fallback_reason": "rest_api"},
            "checked_spaces": [s["space_id"] for s in synced_spaces],
            "skipped_spaces": skipped,
            "changed_spaces": changed_spaces,
            "synced_spaces": synced_spaces,
            "unseen_incoming": [],
            "unseen_ids": [],
            "any_changed": bool(changed_spaces),
            "new_activity": bool(changed_spaces),
            "any_new_badges": False,
            "errors": errors,
        }

    def sync_all_spaces(
        self,
        *,
        account: str | None = None,
        all_accounts: bool = False,
        max_messages_per_space: int | None = None,
        download_media: bool = True,
        fast_probe: bool = False,
        hot_spaces: list[str] | tuple[str, ...] = (),
        progress_cb: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        from .config_store import get_effective_int

        profiles = self.store.list_accounts() if all_accounts else [self.store.get_account(account)]
        results: list[dict[str, Any]] = []
        for prof in profiles:
            if self.policy.is_account_ignored(prof.alias, prof.email):
                continue
            effective_limit = (
                int(max_messages_per_space)
                if max_messages_per_space is not None
                else get_effective_int(
                    "sync_max_messages",
                    state_dir=self.store.state_dir,
                    account=prof.alias,
                    default=250,
                )
            )
            if progress_cb:
                try:
                    progress_cb(f"Syncing {prof.alias} ({prof.email or prof.mode})…")
                except Exception:
                    pass
            if prof.mode == "web":
                try:
                    if fast_probe:
                        probe_res = self.fast_probe_spaces(
                            account=prof.alias,
                            hot_spaces=list(hot_spaces or ()),
                            max_messages_per_space=effective_limit,
                            download_media=download_media,
                        )
                        results.extend(probe_res.get("synced_spaces") or [])
                        for err in probe_res.get("errors") or []:
                            results.append({"account": prof.alias, **err})
                    else:
                        web_results = self._web_sync_account(
                            prof,
                            max_messages_per_space=effective_limit,
                            download_media=download_media,
                            progress_cb=progress_cb,
                        )
                        results.extend(web_results)
                except Exception as exc:
                    results.append({"account": prof.alias, "space_id": "", "error": str(exc)})
                continue
            try:
                listed = self.list_spaces(account=prof.alias, fetch_all=True)
            except Exception as exc:
                results.append({"account": prof.alias, "space_id": "", "error": str(exc)})
                continue
            for sp in listed["spaces"]:
                if progress_cb:
                    try:
                        progress_cb(f"Syncing {prof.alias} · {sp.get('display_name') or sp['space_id']}…")
                    except Exception:
                        pass
                try:
                    results.append(
                        self.sync_space(
                            sp["space_id"],
                            account=prof.alias,
                            max_messages=effective_limit,
                            download_media=download_media,
                        )
                    )
                except Exception as exc:
                    results.append(
                        {"account": prof.alias, "space_id": sp["space_id"], "error": str(exc)}
                    )
        return {
            "synced_spaces": len([r for r in results if not r.get("error")]),
            "errors": [r for r in results if r.get("error")],
            "results": results,
            "vault_stats": self.vault.stats(),
        }

    # ------------------------------------------------------------------
    # Sending, Editing, Deleting, Reactions, Cards v2 & Media
    # ------------------------------------------------------------------

    def upload_attachment(
        self,
        space: str,
        file_path: str | Path,
        *,
        account: str | None = None,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        space_id = self._resolve_space_id(profile, space)
        self.policy.ensure_send_allowed(account=profile.alias, space=space_id)
        p = Path(file_path).expanduser().resolve()
        if not p.exists() or not p.is_file():
            raise FileNotFoundError(f"Attachment file not found: {p}")
        if profile.mode == "web":
            raise NotImplementedError("Direct binary attachment upload requires `oauth` or `service_account` mode.")

        ctype = mimetypes.guess_type(str(p))[0] or "application/octet-stream"
        url = f"{CHAT_UPLOAD_BASE}/{normalize_space_resource(space_id)}/attachments:upload"
        headers = {
            **self._auth_headers(profile),
            "Content-Type": ctype,
        }
        with self._http_client(timeout=60.0) as client:
            resp = client.post(
                url,
                params={"filename": p.name},
                content=p.read_bytes(),
                headers=headers,
            )
            if resp.status_code >= 400:
                raise RuntimeError(f"Attachment upload failed (HTTP {resp.status_code}): {resp.text[:300]}")
            return resp.json()

    def download_media_bytes(self, resource_name: str, *, account: str | None = None) -> bytes:
        profile = self.store.get_account(account)
        if profile.mode == "web":
            raise NotImplementedError("Direct media API download requires `oauth` or `service_account` mode.")
        encoded = urllib.parse.quote(resource_name, safe="/")
        url = f"{CHAT_API_BASE}/media/{encoded}"
        with self._http_client(timeout=60.0) as client:
            resp = client.get(url, params={"alt": "media"}, headers=self._auth_headers(profile))
            if resp.status_code >= 400:
                raise RuntimeError(f"Media download failed (HTTP {resp.status_code}): {resp.text[:300]}")
            return resp.content

    def send_message(
        self,
        space: str,
        text: str = "",
        *,
        account: str | None = None,
        thread_name: str | None = None,
        thread_key: str | None = None,
        attachments: list[str] | None = None,
        cards_v2: list[dict[str, Any]] | None = None,
        voice_message: bool = False,
        voice_profile: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        if voice_message:
            audio_arg = attachments[0] if attachments else None
            return self.send_voice_message(
                space,
                audio_path=audio_arg,
                text=text or None,
                voice_profile=voice_profile,
                account=account,
                dry_run=dry_run,
            )

        profile = self.store.get_account(account)
        space_id = self._resolve_space_id(profile, space)
        sp_meta = self.vault.resolve_space(space_id, account=profile.alias)
        self.policy.ensure_send_allowed(
            account=profile.alias,
            space=sp_meta or space_id,
            thread_id=thread_name or thread_key,
            text=text,
        )
        if not text and not cards_v2 and not attachments:
            raise ValueError("Provide at least one of `text`, `cards_v2`, or `attachments`.")

        outbound_text = normalize_web_markdown_bold(text) if (text and profile.mode == "web") else text
        payload: dict[str, Any] = {}
        if outbound_text:
            payload["text"] = outbound_text
        if cards_v2:
            payload["cardsV2"] = cards_v2

        params: dict[str, Any] = {}
        if thread_name:
            payload["thread"] = {"name": thread_name}
            params["messageReplyOption"] = "REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD"
        elif thread_key:
            payload["thread"] = {"threadKey": thread_key}
            params["messageReplyOption"] = "REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD"

        if dry_run:
            return {
                "dry_run": True,
                "account": profile.alias,
                "mode": profile.mode,
                "space_id": space_id,
                "space_name": self.policy.redact_text(sp_meta["display_name"]) if sp_meta else space_id,
                "params": params,
                "payload": payload,
                "attachments": list(attachments or []),
            }

        if profile.mode == "web":
            if attachments:
                raise NotImplementedError(
                    "Local file attachment uploads are not yet supported in Web Session mode "
                    "(use `voice_message=True` for audio or `oauth`/`service_account` mode for file attachments)."
                )
            return self._web_send_message(profile, space_id, outbound_text)

        if attachments:
            att_refs = []
            for fp in attachments:
                up = self.upload_attachment(space_id, fp, account=profile.alias)
                tok = (up.get("attachmentDataRef") or {}).get("attachmentUploadToken")
                if tok:
                    att_refs.append(
                        {
                            "contentName": Path(fp).name,
                            "attachmentDataRef": {"attachmentUploadToken": tok},
                        }
                    )
            if att_refs:
                payload["attachment"] = att_refs

        raw = self._rest_request(
            profile,
            "POST",
            f"{normalize_space_resource(space_id)}/messages",
            params=params or None,
            json_body=payload,
        )
        norm = normalize_rest_message(
            raw,
            account=profile.alias,
            account_email=profile.email,
            space_name=sp_meta["display_name"] if sp_meta else space_id,
        )
        norm["is_outgoing"] = True
        self.vault.upsert_message(profile.alias, norm, account_email=profile.email)
        return {"dry_run": False, "status": "sent", "message": self.policy.redact_message(norm)[0]}

    def send_voice_message(
        self,
        space: str,
        *,
        audio_path: str | Path | None = None,
        text: str | None = None,
        voice_profile: str | None = None,
        account: str | None = None,
        speech_api_url: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Send a native inline Google Chat voice message (from local audio or Roshi Speech TTS)."""
        profile = self.store.get_account(account)
        space_id = self._resolve_space_id(profile, space)
        sp_meta = self.vault.resolve_space(space_id, account=profile.alias)
        self.policy.ensure_send_allowed(
            account=profile.alias,
            space=sp_meta or space_id,
            text=text or "",
        )
        if not audio_path and not (text and text.strip()):
            raise ValueError("Provide either `audio_path` (local audio file) or `text` (to synthesize via Roshi Speech).")
        if profile.mode != "web":
            raise NotImplementedError(
                "Native inline Google Chat voice messages are only supported in `mode='web'` accounts."
            )

        resolved_audio: Path | None = None
        if audio_path:
            resolved_audio = Path(audio_path).expanduser().resolve()
            if not resolved_audio.is_file():
                raise FileNotFoundError(f"Voice audio file not found: {resolved_audio}")
            if resolved_audio.stat().st_size <= 0:
                raise ValueError(f"Voice audio file is empty: {resolved_audio}")

        if dry_run:
            preview: dict[str, Any] = {
                "dry_run": True,
                "account": profile.alias,
                "account_hint": self._account_hint_for(profile),
                "mode": profile.mode,
                "space_id": space_id,
                "space_name": self.policy.redact_text(sp_meta["display_name"]) if sp_meta else space_id,
                "audio_source": "local_file" if resolved_audio else "roshi_speech_tts",
                "audio_path": str(resolved_audio) if resolved_audio else None,
                "text": text or "",
                "voice_profile": voice_profile or "",
            }
            if resolved_audio is not None:
                prep_meta = prepare_voice_audio_payload(resolved_audio, allow_ffmpeg_compress=False)
                preview["raw_bytes"] = prep_meta["raw_bytes"]
                preview["total_b64_bytes"] = prep_meta["total_b64_bytes"]
                preview["estimated_chunks"] = prep_meta["chunk_count"]
            return preview

        synth_meta: dict[str, Any] | None = None
        if resolved_audio is None:
            synth_meta = synthesize_speech_for_voice_message(
                text or "",
                voice_profile=voice_profile,
                speech_api_url=speech_api_url,
            )
            resolved_audio = Path(synth_meta["audio_path"])

        res = self._web_send_voice_message(
            profile,
            space_id,
            resolved_audio,
            text=text or "",
            synthesized_meta=synth_meta,
        )
        return res

    def download_voice_message(
        self,
        space: str,
        *,
        account: str | None = None,
        play_index: int = -1,
        output_path: str | Path | None = None,
        message_id: str | None = None,
    ) -> dict[str, Any]:
        """Silently capture and download an untranscribed Google Chat voice message (muted, zero playback)."""
        profile = self.store.get_account(account)
        space_id = self._resolve_space_id(profile, space)
        sp_meta = self.vault.resolve_space(space_id, account=profile.alias)
        self.policy.ensure_space_allowed(sp_meta or space_id, account=profile.alias)
        if profile.mode != "web":
            raise NotImplementedError(
                "`download_voice_message` captures web voice messages in `mode='web'`; "
                "use `extract_attachment` / `download_media_bytes` for REST API accounts."
            )
        return self._web_download_voice_message(
            profile,
            space_id,
            play_index=play_index,
            output_path=output_path,
            message_id=message_id,
        )

    def update_message(
        self,
        message_id: str,
        new_text: str,
        *,
        account: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        space_id = message_id.split("/messages/", 1)[0] if "/messages/" in message_id else ""
        self.policy.ensure_send_allowed(account=profile.alias, space=space_id or None, text=new_text)
        if dry_run:
            return {
                "dry_run": True,
                "account": profile.alias,
                "message_id": message_id,
                "new_text": new_text,
            }
        if profile.mode == "web":
            raise NotImplementedError("Editing messages is supported in `oauth` or `service_account` mode.")
        raw = self._rest_request(
            profile,
            "PATCH",
            message_id,
            params={"updateMask": "text"},
            json_body={"text": new_text},
        )
        norm = normalize_rest_message(raw, account=profile.alias, account_email=profile.email)
        self.vault.upsert_message(profile.alias, norm, account_email=profile.email)
        return {"dry_run": False, "status": "updated", "message": self.policy.redact_message(norm)[0]}

    def delete_message(
        self,
        message_id: str,
        *,
        account: str | None = None,
        force: bool = False,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        space_id = message_id.split("/messages/", 1)[0] if "/messages/" in message_id else ""
        self.policy.ensure_send_allowed(account=profile.alias, space=space_id or None)
        if dry_run:
            return {
                "dry_run": True,
                "account": profile.alias,
                "message_id": message_id,
                "force": force,
                "note": "Local vault copy will be preserved with deleted_remotely_at stamp.",
            }
        if profile.mode == "web":
            raise NotImplementedError("Deleting messages is supported in `oauth` or `service_account` mode.")
        self._rest_request(
            profile,
            "DELETE",
            message_id,
            params={"force": "true"} if force else None,
        )
        if space_id:
            self.vault.mark_deleted_remotely(profile.alias, space_id, live_message_ids=set())
        return {"dry_run": False, "status": "deleted_remotely", "message_id": message_id}

    def _resolve_web_reaction_target(
        self,
        profile: AccountProfile,
        *,
        space: str | None = None,
        message_id: str = "",
        reaction_id: str = "",
        text_match: str | None = None,
    ) -> dict[str, str]:
        """Resolve space_id, message_id, text_match, and sender_match from inputs and local vault."""
        rid = (reaction_id or "").strip()
        msg_from_rid = ""
        emoji_from_rid = ""
        if "/reactions/" in rid:
            msg_from_rid, raw_e = rid.split("/reactions/", 1)
            emoji_from_rid = urllib.parse.unquote(raw_e).strip()

        eff_mid = (message_id or msg_from_rid or "").strip()
        explicit_space = self._resolve_space_id(profile, space) if (space and space.strip()) else ""

        space_id = explicit_space
        if not space_id and "/messages/" in eff_mid:
            space_id = eff_mid.split("/messages/", 1)[0].strip()

        vaulted: dict[str, Any] | None = None
        if eff_mid:
            try:
                vaulted = self.vault.get_message(
                    eff_mid,
                    account=profile.alias,
                    space_id=space_id or None,
                )
            except PermissionError:
                raise
            except Exception:
                vaulted = None

        if not space_id and vaulted:
            space_id = str(vaulted.get("space_id") or "").strip()
        if vaulted and not eff_mid.startswith("spaces/"):
            eff_mid = str(vaulted.get("message_id") or eff_mid)

        eff_text = (text_match or "").strip()
        if not eff_text and vaulted:
            eff_text = str(vaulted.get("text") or "").strip()
        eff_sender = str(vaulted.get("sender_name") or "").strip() if vaulted else ""

        return {
            "space_id": space_id,
            "message_id": eff_mid,
            "text_match": eff_text,
            "sender_match": eff_sender,
            "emoji_from_reaction_id": emoji_from_rid,
        }

    def list_reactions(
        self,
        message_id: str,
        *,
        account: str | None = None,
        space: str | None = None,
        text_match: str | None = None,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        target = self._resolve_web_reaction_target(
            profile,
            space=space,
            message_id=message_id,
            text_match=text_match,
        )
        space_id = target["space_id"]
        if space_id:
            self.policy.ensure_space_allowed(space_id, account=profile.alias)

        if profile.mode == "web":
            if not space_id:
                raise ValueError(
                    "Could not determine target space for web reaction lookup; "
                    "pass a full `spaces/<id>/messages/<msg>` ID or `space`."
                )
            if not target["message_id"] and not target["text_match"]:
                raise ValueError("Provide `message_id` or `text_match` to list reactions.")
            res = self._web_list_reactions(
                profile,
                space_id,
                message_id=target["message_id"],
                text_match=target["text_match"],
                sender_match=target["sender_match"],
            )
            eff_mid = target["message_id"] or str(res.get("dom_message_id") or "")
            if eff_mid:
                self.vault.update_message_reactions(profile.alias, eff_mid, res.get("reactions") or [])
            return {
                "account": profile.alias,
                "mode": "web",
                "space_id": str(res.get("space_id") or space_id),
                "message_id": eff_mid or message_id,
                "count": len(res.get("reactions") or []),
                "reactions": res.get("reactions") or [],
                "matched_by": res.get("matched_by", ""),
            }

        data = self._rest_request(profile, "GET", f"{message_id}/reactions")
        items = []
        for r in data.get("reactions") or []:
            user = r.get("user") or {}
            if self.policy.is_sender_ignored([user.get("displayName"), user.get("email"), user.get("name")]):
                continue
            items.append(
                {
                    "reaction_id": str(r.get("name") or ""),
                    "emoji": str((r.get("emoji") or {}).get("unicode") or ""),
                    "sender_name": self.policy.redact_text(str(user.get("displayName") or "")),
                    "sender_id": str(user.get("name") or ""),
                }
            )
        return {"message_id": message_id, "count": len(items), "reactions": items}

    def list_message_reactions(
        self,
        space_id: str,
        message_id: str = "",
        text_match: str = "",
        *,
        account: str | None = None,
        sender_match: str = "",
    ) -> dict[str, Any]:
        """List emoji reactions on a message identified by `message_id` and/or `text_match`."""
        profile = self.store.get_account(account)
        resolved_space = self._resolve_space_id(profile, space_id)
        self.policy.ensure_space_allowed(resolved_space, account=profile.alias)
        if not (message_id or "").strip() and not (text_match or "").strip():
            raise ValueError("Provide `message_id` or `text_match` to list message reactions.")

        if profile.mode == "web":
            target = self._resolve_web_reaction_target(
                profile,
                space=resolved_space,
                message_id=message_id,
                text_match=text_match,
            )
            eff_sender = sender_match.strip() or target["sender_match"]
            res = self._web_list_reactions(
                profile,
                target["space_id"] or resolved_space,
                message_id=target["message_id"],
                text_match=target["text_match"],
                sender_match=eff_sender,
            )
            eff_mid = target["message_id"] or str(res.get("dom_message_id") or "")
            if eff_mid:
                self.vault.update_message_reactions(profile.alias, eff_mid, res.get("reactions") or [])
            return {
                "account": profile.alias,
                "mode": "web",
                "space_id": str(res.get("space_id") or resolved_space),
                "message_id": eff_mid,
                "count": len(res.get("reactions") or []),
                "reactions": res.get("reactions") or [],
                "matched_by": res.get("matched_by", ""),
            }

        eff_mid = (message_id or "").strip()
        if not eff_mid and text_match.strip():
            needle = text_match.strip().lower()
            cached = self.vault.get_messages(resolved_space, account=profile.alias, search=text_match, limit=5)
            msgs = cached.get("messages") or []
            if not msgs:
                msgs = self.fetch_messages_live(resolved_space, account=profile.alias, max_messages=50)
            for m in msgs:
                if needle in str(m.get("text") or "").lower():
                    eff_mid = str(m.get("message_id") or "")
                    break
        if not eff_mid:
            raise LookupError(f"Message matching {text_match!r} was not found in {resolved_space}.")
        return self.list_reactions(eff_mid, account=profile.alias)

    def add_reaction(
        self,
        message_id: str,
        emoji: str,
        *,
        account: str | None = None,
        dry_run: bool = False,
        space: str | None = None,
        text_match: str | None = None,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        target = self._resolve_web_reaction_target(
            profile,
            space=space,
            message_id=message_id,
            text_match=text_match,
        )
        space_id = target["space_id"]
        self.policy.ensure_send_allowed(account=profile.alias, space=space_id or None)
        emoji_info = resolve_emoji_query(emoji)

        if dry_run:
            return {
                "dry_run": True,
                "account": profile.alias,
                "mode": profile.mode,
                "space_id": space_id,
                "message_id": target["message_id"] or message_id,
                "emoji": emoji_info["emoji"],
                "raw_emoji": emoji,
            }

        if profile.mode == "web":
            if not space_id:
                raise ValueError(
                    "Could not determine target space for web reaction; "
                    "pass a full `spaces/<id>/messages/<msg>` ID or `space`."
                )
            if not target["message_id"] and not target["text_match"]:
                raise ValueError("Provide `message_id` or `text_match` to react to a message.")
            res = self._web_add_reaction(
                profile,
                space_id,
                emoji=emoji,
                message_id=target["message_id"],
                text_match=target["text_match"],
                sender_match=target["sender_match"],
            )
            eff_mid = target["message_id"] or message_id
            if eff_mid and isinstance(res.get("reactions"), list):
                self.vault.update_message_reactions(profile.alias, eff_mid, res["reactions"])
            return {
                "dry_run": False,
                "account": profile.alias,
                "mode": "web",
                "space_id": str(res.get("space_id") or space_id),
                "message_id": eff_mid,
                **{k: v for k, v in res.items() if k != "space_id"},
            }

        raw = self._rest_request(
            profile,
            "POST",
            f"{message_id}/reactions",
            json_body={"emoji": {"unicode": emoji_info["emoji"]}},
        )
        return {"dry_run": False, "status": "reacted", "reaction": raw}

    def delete_reaction(
        self,
        reaction_id: str = "",
        *,
        account: str | None = None,
        dry_run: bool = True,
        message_id: str = "",
        emoji: str = "",
        space: str | None = None,
        text_match: str | None = None,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        target = self._resolve_web_reaction_target(
            profile,
            space=space,
            message_id=message_id,
            reaction_id=reaction_id,
            text_match=text_match,
        )
        space_id = target["space_id"]
        eff_emoji = (emoji or target["emoji_from_reaction_id"] or "").strip()
        self.policy.ensure_send_allowed(account=profile.alias, space=space_id or None)

        if dry_run:
            return {
                "dry_run": True,
                "account": profile.alias,
                "mode": profile.mode,
                "reaction_id": reaction_id,
                "space_id": space_id,
                "message_id": target["message_id"],
                "emoji": eff_emoji,
            }

        if profile.mode == "web":
            if not space_id:
                raise ValueError(
                    "Could not determine target space for web reaction removal; "
                    "pass a full `spaces/<id>/messages/<msg>` ID or `space`."
                )
            if not target["message_id"] and not target["text_match"]:
                raise ValueError("Deleting a reaction in web mode requires `message_id` (or `reaction_id`).")
            if not eff_emoji:
                raise ValueError(
                    "Deleting a reaction in web mode requires `emoji` (or `reaction_id` encoding `/reactions/<emoji>`)."
                )
            res = self._web_delete_reaction(
                profile,
                space_id,
                emoji=eff_emoji,
                message_id=target["message_id"],
                text_match=target["text_match"],
                sender_match=target["sender_match"],
            )
            eff_mid = target["message_id"] or message_id
            if eff_mid and isinstance(res.get("reactions"), list):
                self.vault.update_message_reactions(profile.alias, eff_mid, res["reactions"])
            return {
                "dry_run": False,
                "account": profile.alias,
                "mode": "web",
                "space_id": str(res.get("space_id") or space_id),
                "message_id": eff_mid,
                **{k: v for k, v in res.items() if k != "space_id"},
            }

        if not reaction_id:
            raise ValueError("Deleting a reaction in REST mode requires `reaction_id`.")
        self._rest_request(profile, "DELETE", reaction_id)
        return {"dry_run": False, "status": "reaction_removed", "reaction_id": reaction_id}

    def get_read_state(self, space: str, *, account: str | None = None) -> dict[str, Any]:
        profile = self.store.get_account(account)
        space_id = self._resolve_space_id(profile, space)
        if profile.mode not in ("oauth", "env"):
            sp = self.vault.resolve_space(space_id, account=profile.alias)
            return {
                "space_id": space_id,
                "last_read_ms": int(sp["last_read_ms"]) if sp else 0,
                "source": "vault",
            }
        raw = self._rest_request(profile, "GET", f"users/me/{normalize_space_resource(space_id)}/spaceReadState")
        lrt = str(raw.get("lastReadTime") or "")
        return {
            "space_id": space_id,
            "last_read_time": lrt,
            "last_read_ms": parse_rfc3339_to_ms(lrt),
            "source": "api",
        }

    def update_read_state(
        self,
        space: str,
        *,
        last_read_time: str | None = None,
        account: str | None = None,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        space_id = self._resolve_space_id(profile, space)
        self.policy.ensure_space_allowed(space_id, account=profile.alias)
        ts = last_read_time or now_iso()
        if profile.mode in ("oauth", "env"):
            raw = self._rest_request(
                profile,
                "PATCH",
                f"users/me/{normalize_space_resource(space_id)}/spaceReadState",
                params={"updateMask": "lastReadTime"},
                json_body={"lastReadTime": ts},
            )
            ts = str(raw.get("lastReadTime") or ts)
        self.vault.upsert_space(
            profile.alias,
            {"space_id": space_id, "last_read_ms": parse_rfc3339_to_ms(ts)},
            account_email=profile.email,
        )
        return {"status": "marked_read", "space_id": space_id, "last_read_time": ts}

    # ------------------------------------------------------------------
    # Incoming Webhooks (Zero-OAuth Push Messaging)
    # ------------------------------------------------------------------

    def send_webhook_message(
        self,
        webhook: str = "",
        text: str = "",
        *,
        thread_key: str | None = None,
        cards_v2: list[dict[str, Any]] | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        hook_name, url = self.store.get_webhook_url(webhook)
        self.policy.ensure_send_allowed(space=hook_name, thread_id=thread_key, text=text)
        if not text and not cards_v2:
            raise ValueError("Provide `text` or `cards_v2` for webhook message.")
        payload: dict[str, Any] = {}
        if text:
            payload["text"] = text
        if cards_v2:
            payload["cardsV2"] = cards_v2
        params: dict[str, str] = {}
        if thread_key:
            payload["thread"] = {"threadKey": thread_key}
            params["messageReplyOption"] = "REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD"

        if dry_run:
            return {
                "dry_run": True,
                "webhook": hook_name,
                "masked_url": mask_webhook_url(url),
                "params": params,
                "payload": payload,
            }

        with self._http_client() as client:
            resp = client.post(url, params=params or None, json=payload)
            if resp.status_code >= 400:
                raise RuntimeError(f"Webhook POST failed (HTTP {resp.status_code}): {resp.text[:300]}")
            data = resp.json() if resp.content else {}
        return {
            "dry_run": False,
            "status": "sent",
            "webhook": hook_name,
            "masked_url": mask_webhook_url(url),
            "message_id": data.get("name", ""),
        }

    # ------------------------------------------------------------------
    # Space Resolution & Web Session Transport (`mode='web'`)
    # ------------------------------------------------------------------

    def _resolve_space_id(self, profile: AccountProfile, space: str) -> str:
        s = space.strip()
        if s.startswith("spaces/"):
            return s
        cached = self.vault.resolve_space(s, account=profile.alias)
        if cached:
            return str(cached["space_id"])
        # Refresh space list once if not cached
        if profile.mode in ("oauth", "service_account", "env", "web"):
            listed = self.list_spaces(account=profile.alias, fetch_all=True)
            low = s.lower()
            for sp in listed["spaces"]:
                if low == sp["display_name"].lower():
                    return str(sp["space_id"])
            for sp in listed["spaces"]:
                if low in sp["display_name"].lower():
                    return str(sp["space_id"])
        return normalize_space_resource(s) if re.fullmatch(r"[A-Za-z0-9_-]{6,}", s) else s

    @staticmethod
    def _sanitize_playwright_cookies(cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for c in cookies or []:
            if not isinstance(c, dict):
                continue
            name = str(c.get("name") or "").strip()
            value = c.get("value")
            domain = str(c.get("domain") or "").strip()
            if not name or value is None or not domain:
                continue
            path = str(c.get("path") or "/") or "/"
            secure = bool(c.get("secure", False))
            item: dict[str, Any] = {
                "name": name,
                "value": str(value),
            }
            if domain.startswith("."):
                item["domain"] = domain
                item["path"] = path
            else:
                scheme = "https" if (secure or name.startswith(("__Secure-", "__Host-"))) else "http"
                item["url"] = f"{scheme}://{domain}{path}"
            if c.get("expires") is not None:
                try:
                    exp = float(c["expires"])
                    if exp > 0:
                        item["expires"] = exp
                except (TypeError, ValueError):
                    pass
            if "httpOnly" in c:
                item["httpOnly"] = bool(c["httpOnly"])
            if "secure" in c:
                item["secure"] = secure
            same_site = str(c.get("sameSite") or "").strip()
            if same_site in ("Strict", "Lax", "None"):
                item["sameSite"] = same_site
            out.append(item)
        return out

    def _cookies_marker_path(self, profile: AccountProfile) -> Path:
        return Path(profile.profile_dir) / ".cookies_hydrated_mtime"

    def _persist_context_cookies(self, ctx: Any, profile: AccountProfile) -> None:
        """Persist Google's rotated cookies from an authenticated context back into encrypted storage."""
        try:
            fresh = ctx.cookies(
                [
                    "https://chat.google.com",
                    "https://mail.google.com",
                    "https://google.com",
                    "https://accounts.google.com",
                ]
            )
            cmap = {c.get("name"): c.get("value") for c in (fresh or []) if isinstance(c, dict) and c.get("name")}
            if any(k in cmap for k in SAPISID_COOKIE_NAMES):
                saved_path = self.store.save_cookies(profile, fresh)
                try:
                    self._cookies_marker_path(profile).write_text(
                        f"{saved_path.stat().st_mtime:.6f}\n",
                        encoding="utf-8",
                    )
                except OSError:
                    pass
        except Exception:
            pass

    def _open_web_context(self, playwright: Any, profile: AccountProfile, headless: bool = True) -> Any:
        saved_browser = (
            str(profile.extra.get("browser") or "").strip()
            if isinstance(profile.extra, dict)
            else ""
        )
        channel, browser_path = detect_system_browser_channel(
            saved_browser or None,
            state_dir=self.store.state_dir,
        )
        Path(profile.profile_dir).mkdir(parents=True, exist_ok=True)
        launch_kwargs: dict[str, Any] = {
            "user_data_dir": str(profile.profile_dir),
            "headless": headless,
            "ignore_default_args": ["--enable-automation", "--no-sandbox"],
        }
        if channel:
            launch_kwargs["channel"] = channel
        elif browser_path and Path(browser_path).is_file():
            launch_kwargs["executable_path"] = browser_path
        try:
            ctx = playwright.chromium.launch_persistent_context(**launch_kwargs)
        except Exception:
            launch_kwargs.pop("channel", None)
            launch_kwargs.pop("executable_path", None)
            ctx = playwright.chromium.launch_persistent_context(**launch_kwargs)

        # Hydrate saved encrypted cookies ONLY when profile_dir lacks SAPISID or cookies.json is newer
        # (prevents overwriting Google's freshly rotated PSIDTS cookies inside profile_dir!)
        try:
            cookies_path = Path(profile.cookies_file) if profile.cookies_file else None
            marker = self._cookies_marker_path(profile)
            needs_hydrate = False
            cookies_mtime = cookies_path.stat().st_mtime if (cookies_path and cookies_path.is_file()) else 0.0
            if cookies_mtime > 0:
                last_hydrated = 0.0
                if marker.is_file():
                    try:
                        last_hydrated = float(marker.read_text(encoding="utf-8").strip())
                    except Exception:
                        last_hydrated = 0.0
                if cookies_mtime > last_hydrated + 0.01:
                    needs_hydrate = True
                else:
                    try:
                        existing_c = ctx.cookies(["https://chat.google.com", "https://google.com"])
                        cmap = {c.get("name") for c in (existing_c or []) if isinstance(c, dict)}
                        if not any(k in cmap for k in SAPISID_COOKIE_NAMES):
                            needs_hydrate = True
                    except Exception:
                        needs_hydrate = True
            if needs_hydrate:
                saved_cookies = self._sanitize_playwright_cookies(self.store.load_cookies_list(profile))
                if saved_cookies:
                    try:
                        ctx.add_cookies(saved_cookies)
                    except Exception:
                        for c_item in saved_cookies:
                            try:
                                ctx.add_cookies([c_item])
                            except Exception:
                                pass
                    try:
                        marker.write_text(f"{cookies_mtime:.6f}\n", encoding="utf-8")
                    except OSError:
                        pass
        except Exception:
            pass
        return ctx

    @staticmethod
    def _extract_web_spaces(page: Any) -> list[dict[str, Any]]:
        excluded_json = json.dumps(sorted(GENERIC_WEB_SPACE_LABELS))
        script = (
            r"""() => {
                const EXCLUDED = new Set("""
            + excluded_json
            + r""");
                const normLabel = (s) => String(s || '').replace(/\s+/g, ' ').trim();
                const isExcluded = (s) => {
                    const n = normLabel(s).toLowerCase();
                    return !n || EXCLUDED.has(n);
                };
                const pickName = (el) => {
                    const skipTexts = new Set();
                    if (el.querySelectorAll) {
                        el.querySelectorAll('button[aria-label], [role="button"][aria-label]').forEach(btn => {
                            const ba = normLabel(btn.getAttribute('aria-label') || '');
                            if (isExcluded(ba)) {
                                if (ba) skipTexts.add(ba.toLowerCase());
                                const bt = normLabel(btn.innerText || '');
                                if (bt) skipTexts.add(bt.toLowerCase());
                            }
                        });
                    }
                    const sources = [el.getAttribute('aria-label') || '', el.innerText || ''];
                    for (const src of sources) {
                        const lines = String(src || '')
                            .split('\n')
                            .map(normLabel)
                            .filter(Boolean);
                        for (const line of lines) {
                            const low = line.toLowerCase();
                            if (isExcluded(line) || skipTexts.has(low)) continue;
                            return line;
                        }
                    }
                    return '';
                };
                const byId = new Map();
                const out = [];
                document.querySelectorAll('[data-group-id], a[href*="/room/"], a[href*="/dm/"], a[href*="/space/"]').forEach(el => {
                    const gid = (el.getAttribute('data-group-id') || '').trim();
                    const href = (el.getAttribute('href') || '').trim();
                    if (gid && (gid === 'pinned-item' || !gid.includes('/'))) return;
                    let webGroup = gid;
                    let kind = 'space';
                    let slug = '';
                    if (gid) {
                        const parts = gid.split('/');
                        kind = (parts[0] || 'space').toLowerCase();
                        slug = parts.slice(1).join('/');
                    } else if (href) {
                        const m = href.match(/\/(room|dm|space|chat)\/([A-Za-z0-9_-]+)/);
                        if (!m) return;
                        kind = m[1].toLowerCase();
                        slug = m[2];
                        webGroup = (kind === 'dm' ? 'dm/' : 'space/') + slug;
                    }
                    if (!slug) return;
                    const id = 'spaces/' + slug;
                    const role = (el.getAttribute('role') || '').toLowerCase();
                    const isMainPane = role === 'main' || Boolean(el.closest && el.closest('[role="main"]'));
                    const name = pickName(el);
                    const spaceType = kind === 'dm' ? 'DIRECT_MESSAGE' : 'SPACE';
                    if (!byId.has(id)) {
                        const entry = {
                            space_id: id,
                            web_group_id: webGroup,
                            display_name: name,
                            space_type: spaceType,
                            _fromMain: isMainPane,
                        };
                        byId.set(id, entry);
                        out.push(entry);
                    } else {
                        const existing = byId.get(id);
                        const existingBad = isExcluded(existing.display_name);
                        if (name && (existingBad || (existing._fromMain && !isMainPane))) {
                            existing.display_name = name;
                            existing._fromMain = isMainPane;
                            if (!existing.web_group_id && webGroup) existing.web_group_id = webGroup;
                            if (existing.space_type !== 'DIRECT_MESSAGE' && spaceType === 'DIRECT_MESSAGE') {
                                existing.space_type = spaceType;
                            }
                        }
                    }
                });
                return out
                    .filter(item => item.display_name || item.web_group_id)
                    .map(({_fromMain, ...rest}) => rest);
            }"""
        )
        items = page.evaluate(script)
        return items if isinstance(items, list) else []

    def _collect_web_attachment_cookies(self, context: Any, page: Any) -> list[dict[str, Any]]:
        if page is not None and hasattr(page, "client") and hasattr(page.client, "get_cookies"):
            return list(
                page.client.get_cookies(
                    domains=["google.com", "chat.google.com", "googleusercontent.com"]
                )
                or []
            )
        if context is not None and hasattr(context, "cookies"):
            return list(
                context.cookies(
                    [
                        "https://chat.google.com",
                        "https://google.com",
                        "https://googleusercontent.com",
                    ]
                )
                or []
            )
        return []

    @staticmethod
    def _candidate_web_attachment_urls(attachment: dict[str, Any]) -> list[str]:
        """Return ordered deduplicated candidate download URLs, preferring full-resolution `=s0` for lh3 images."""
        dl = str(attachment.get("download_uri") or "").strip()
        thumb = str(attachment.get("thumbnail_uri") or "").strip()
        candidates: list[str] = []

        def _add(url: str) -> None:
            u = str(url or "").strip()
            if u and u not in candidates:
                candidates.append(u)

        for raw in (dl, thumb):
            if not raw:
                continue
            if re.search(r"lh3\.googleusercontent\.com/(?:chat_attachment|p)/|googleusercontent\.com/chat_attachment/", raw, re.IGNORECASE):
                m = re.match(r"^([^?#]+)(.*)$", raw)
                if m:
                    base = re.sub(r"=(?:[whs]\d+|d|rw|no)(?:-[A-Za-z0-9_]+)*$", "", m.group(1), flags=re.IGNORECASE)
                    _add(f"{base}=s0{m.group(2)}")
            _add(raw)
        return candidates

    @staticmethod
    def _download_from_candidate_urls(
        urls: list[str],
        cookies: list[dict[str, Any]],
        *,
        raw_name: str,
    ) -> tuple[bytes, str, str]:
        last_exc: Exception | None = None
        for u in urls:
            try:
                blob, ctype = download_authenticated_url(
                    u,
                    cookies,
                    min_bytes=1,
                    reject_html=True,
                )
                return blob, ctype, infer_media_extension(ctype, raw_name)
            except Exception as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise FileNotFoundError("Web attachment has no downloadable URL.")

    @staticmethod
    def _browser_fetch_web_attachment(
        page: Any,
        urls: list[str],
        *,
        raw_name: str,
    ) -> tuple[bytes, str, str] | None:
        """Fallback: fetch attachment bytes directly inside the authenticated Google Chat browser page."""
        import base64

        if page is None or not hasattr(page, "evaluate"):
            return None
        for u in urls:
            try:
                res = page.evaluate(
                    """async (targetUrl) => {
                        const resp = await fetch(targetUrl, { credentials: 'include' });
                        if (!resp.ok) return { ok: false, status: resp.status };
                        const ct = String(resp.headers.get('content-type') || 'application/octet-stream').split(';')[0].trim().toLowerCase();
                        if (ct.startsWith('text/html')) return { ok: false, html: true, status: resp.status };
                        const buf = await resp.arrayBuffer();
                        const bytes = new Uint8Array(buf);
                        if (!bytes.length) return { ok: false, empty: true };
                        let bin = '';
                        const chunk = 0x8000;
                        for (let i = 0; i < bytes.length; i += chunk) {
                            bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
                        }
                        return { ok: true, content_type: ct, b64: btoa(bin) };
                    }""",
                    u,
                )
                if isinstance(res, dict) and res.get("ok") and res.get("b64"):
                    blob = base64.b64decode(str(res["b64"]))
                    ctype = str(res.get("content_type") or "application/octet-stream")
                    if blob:
                        return blob, ctype, infer_media_extension(ctype, raw_name)
            except Exception:
                continue
        return None

    def _download_web_attachment_with_profile(
        self,
        profile: AccountProfile,
        attachment: dict[str, Any],
        *,
        cookies: list[dict[str, Any]] | None = None,
    ) -> tuple[bytes, str, str]:
        urls = self._candidate_web_attachment_urls(attachment)
        if not urls:
            raise FileNotFoundError("Web attachment has no downloadable URL.")

        raw_name = str(
            attachment.get("content_name") or attachment.get("name") or "attachment"
        ).strip()
        cookie_list = list(cookies) if cookies is not None else self.store.load_cookies_list(profile)
        if cookie_list:
            try:
                return self._download_from_candidate_urls(urls, cookie_list, raw_name=raw_name)
            except Exception:
                if cookies is not None:
                    raise

        if self._is_live_web_profile(profile):
            handled, proxied = self._try_daemon_bridge_execute(
                "download_web_attachment_raw",
                {
                    "account": profile.alias,
                    "attachment": dict(attachment),
                },
                timeout=60.0,
            )
            if handled and isinstance(proxied, dict) and proxied.get("b64"):
                import base64

                blob = base64.b64decode(str(proxied["b64"]))
                ctype = str(proxied.get("content_type") or "application/octet-stream")
                ext = str(proxied.get("extension") or infer_media_extension(ctype, raw_name))
                return blob, ctype, ext

        def _op(context: Any, page: Any, transport: str) -> tuple[list[dict[str, Any]], tuple[bytes, str, str] | None]:
            from_live = transport in ("twin_bridge", "live_browser_cdp")
            self._ensure_chat_loaded(context, page, profile, from_live_browser=from_live)
            live_cookies = self._collect_web_attachment_cookies(context, page)
            self._persist_context_cookies(context, profile)
            try:
                return live_cookies, self._download_from_candidate_urls(
                    urls, live_cookies, raw_name=raw_name
                )
            except Exception:
                fetched = self._browser_fetch_web_attachment(page, urls, raw_name=raw_name)
                return live_cookies, fetched

        live_cookies, downloaded = self._run_web_page(
            profile,
            _op,
            status_text="Refreshing cookies for chat attachment…",
            allow_fresh_tab_retry=True,
        )
        if downloaded is not None:
            return downloaded
        return self._download_from_candidate_urls(urls, live_cookies, raw_name=raw_name)

    def download_web_attachment(
        self,
        attachment: dict[str, Any],
        *,
        account: str | None = None,
    ) -> tuple[bytes, str, str]:
        """Download a Google Chat Web attachment (`chat_attachment` / `get_attachment_url`) using session cookies."""
        profile = self.store.get_account(account)
        return self._download_web_attachment_with_profile(profile, attachment)

    def _hydrate_or_download_attachments(
        self,
        profile: AccountProfile,
        msg: dict[str, Any],
        *,
        download_media: bool = False,
        cookies: list[dict[str, Any]] | None = None,
    ) -> int:
        atts = msg.get("attachments") or []
        if not atts:
            return 0
        saved = 0
        _red_check, rcount = self.policy.redact_message(msg)
        blocked_redaction = bool(rcount > 0 and self.policy.block_media_on_redacted)

        for idx, att in enumerate(atts):
            if not isinstance(att, dict):
                continue
            att_index = int(att.get("index", idx))
            existing = self.vault.get_attachment_record(
                msg["message_id"], att_index, account=profile.alias
            )
            if existing and Path(existing["local_path"]).exists():
                att["local_path"] = existing["local_path"]
                att["sha256"] = existing["sha256"]
                att["size_bytes"] = existing["size_bytes"]
                if (
                    not att.get("content_type")
                    or att.get("content_type") in ("image/*", "application/octet-stream")
                ) and existing.get("content_type"):
                    att["content_type"] = existing["content_type"]
                continue
            if not download_media or blocked_redaction:
                continue

            rname = str(att.get("resource_name") or "").strip()
            dl_url = str(att.get("download_uri") or att.get("thumbnail_uri") or "").strip()
            file_name = str(att.get("content_name") or att.get("name") or f"attachment_{att_index}").strip().rstrip(".")
            content_type = str(att.get("content_type") or "application/octet-stream").strip()
            try:
                if rname:
                    blob = self.download_media_bytes(rname, account=profile.alias)
                    rec_rname = rname
                elif profile.mode == "web" and dl_url and str(att.get("kind") or "") != "drive":
                    blob, dl_ctype, ext = self._download_web_attachment_with_profile(
                        profile, att, cookies=cookies
                    )
                    rec_rname = f"web_att:{msg['space_id']}:{att.get('attachment_id') or att_index}"
                    if not content_type or content_type in ("image/*", "application/octet-stream"):
                        content_type = dl_ctype
                        att["content_type"] = dl_ctype
                    if not Path(file_name).suffix and ext:
                        file_name = f"{file_name}{ext}"
                        att["name"] = file_name
                        att["content_name"] = file_name
                else:
                    continue

                rec = self.vault.record_attachment_file(
                    account=profile.alias,
                    space_id=msg["space_id"],
                    message_id=msg["message_id"],
                    attachment_index=att_index,
                    resource_name=rec_rname,
                    file_name=file_name,
                    content_type=content_type or "application/octet-stream",
                    data=blob,
                )
                att["local_path"] = rec["local_path"]
                att["sha256"] = rec["sha256"]
                att["size_bytes"] = rec["size_bytes"]
                saved += 1
            except Exception:
                pass
        return saved

    @staticmethod
    def _extract_web_messages(
        page: Any,
        profile: AccountProfile,
        space_id: str,
        space_name: str,
        *,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        slug = space_id.replace("spaces/", "").strip()
        raw_items = page.evaluate(
            EXTRACT_WEB_MESSAGES_JS,
            {"maxCount": int(limit), "targetSlug": slug},
        )
        messages: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_items or []):
            text = str(item.get("text") or "").strip()
            parsed_attachments: list[dict[str, Any]] = []
            for a_idx, raw_att in enumerate(item.get("attachments") or []):
                if not isinstance(raw_att, dict):
                    continue
                att_id = str(raw_att.get("attachment_id") or "").strip()
                drive_id = str(raw_att.get("drive_file_id") or "").strip()
                dl_uri = str(raw_att.get("download_uri") or "").strip()
                thumb_uri = str(raw_att.get("thumbnail_uri") or "").strip()
                alt = str(raw_att.get("alt") or "").strip()
                name = str(raw_att.get("name") or raw_att.get("content_name") or alt or f"attachment_{a_idx + 1}").strip()
                content_name = str(raw_att.get("content_name") or name).strip()
                att_entry: dict[str, Any] = {
                    "index": int(raw_att.get("index") if raw_att.get("index") is not None else a_idx),
                    "name": name,
                    "content_name": content_name,
                    "content_type": str(raw_att.get("content_type") or "application/octet-stream").strip(),
                    "resource_name": "",
                    "drive_file_id": drive_id,
                    "download_uri": dl_uri,
                    "thumbnail_uri": thumb_uri,
                    "source": "web_dom",
                }
                if att_id:
                    att_entry["attachment_id"] = att_id
                if alt:
                    att_entry["alt"] = alt
                if raw_att.get("kind"):
                    att_entry["kind"] = str(raw_att["kind"])
                if raw_att.get("width"):
                    att_entry["width"] = int(raw_att["width"])
                if raw_att.get("height"):
                    att_entry["height"] = int(raw_att["height"])
                parsed_attachments.append(att_entry)

            if not text and not parsed_attachments:
                continue
            sender_name = str(item.get("sender_name") or "Unknown").strip() or "Unknown"
            raw_ts = str(item.get("create_time") or "").strip()
            ts_ms = 0
            if raw_ts.isdigit():
                val = int(raw_ts)
                ts_ms = val if val > 10_000_000_000 else val * 1000
            else:
                ts_ms = parse_rfc3339_to_ms(raw_ts)
            if not ts_ms:
                ts_ms = int(time.time() * 1000) - (max(0, len(raw_items) - idx) * 1000)

            raw_mid = str(item.get("message_id") or "").strip()
            if raw_mid:
                mid = raw_mid if raw_mid.startswith("spaces/") else f"{space_id}/messages/{raw_mid}"
            else:
                att_hash_part = "|".join(
                    str(a.get("attachment_id") or a.get("drive_file_id") or a.get("download_uri") or a.get("name") or "")
                    for a in parsed_attachments
                )
                digest = hashlib.sha256(
                    f"{space_id}|{sender_name}|{raw_ts}|{text}|{att_hash_part}".encode("utf-8", errors="ignore")
                ).hexdigest()[:20]
                mid = f"{space_id}/messages/web_{digest}"

            thread_id = str(item.get("thread_id") or "").strip()
            if thread_id and not thread_id.startswith("spaces/"):
                thread_id = f"{space_id}/threads/{thread_id}"

            parsed_reactions = [
                _normalize_chip_record(r)
                for r in (item.get("reactions") or [])
                if isinstance(r, dict) and str(r.get("emoji") or "").strip()
            ]

            messages.append(
                {
                    "account": profile.alias,
                    "account_email": profile.email,
                    "space_id": space_id,
                    "space_name": space_name,
                    "message_id": mid,
                    "thread_id": thread_id,
                    "sender_id": sender_name,
                    "sender_name": sender_name,
                    "sender_email": "",
                    "sender_type": "HUMAN",
                    "is_outgoing": bool(
                        profile.email and profile.email.lower() in sender_name.lower()
                    ),
                    "create_time": raw_ts if ("T" in raw_ts and raw_ts.endswith("Z")) else now_iso(),
                    "create_time_ms": ts_ms,
                    "last_update_time": "",
                    "text": text,
                    "formatted_text": text,
                    "mentions": [],
                    "reactions": parsed_reactions,
                    "attachments": parsed_attachments,
                    "cards": [],
                }
            )
        return messages

    def _has_unsaved_chat_state(self, page: Any) -> bool:
        """Return True if the active Google Chat tab has unsaved composer text or an open voice recorder."""
        try:
            res = page.evaluate(
                """() => {
                    if (document.querySelector('[aria-label="Audio Recording Dialog"]')) return true;
                    const boxes = Array.from(document.querySelectorAll('[role="textbox"][contenteditable="true"]'));
                    return boxes.some(b => (b.innerText || b.textContent || '').trim().length > 0);
                }"""
            )
            return res is True
        except Exception:
            return False

    def _spa_click_space(self, page: Any, slug: str, group_candidates: list[str]) -> bool:
        """Switch Google Chat spaces inside the SPA (zero full-page unload / zero beforeunload dialog)."""
        for gid in group_candidates:
            try:
                loc = page.locator(f'[data-group-id="{gid}"]').first
                if loc.count() > 0 and loc.is_visible():
                    loc.click(timeout=5_000)
                    page.wait_for_timeout(1500)
                    return True
            except Exception:
                continue

        # Secondary SPA click via DOM query (covers DM/space links and suffix-matched data-group-id rows)
        try:
            clicked = page.evaluate(
                """(slug) => {
                    if (!slug) return false;
                    const direct = document.querySelector(
                        `[data-group-id$="/${slug}"], a[href*="/${slug}"]`
                    );
                    if (direct && typeof direct.click === 'function') {
                        direct.click();
                        return true;
                    }
                    return false;
                }""",
                slug,
            )
            if clicked:
                page.wait_for_timeout(1500)
                return True
        except Exception:
            pass
        return False

    _GENERIC_WEB_SPACE_LABELS = GENERIC_WEB_SPACE_LABELS

    @staticmethod
    def _soft_refresh_parked_web_space(page: Any) -> bool:
        """Gently scroll a parked Google Chat tab to bottom without reload or focus steal.

        Returns True when a Jump-to-bottom control was clicked or the message scroller
        actually moved downward, signaling that new DOM items may have rendered.
        """
        try:
            res = page.evaluate(
                """() => {
                    const isVisible = (el) => {
                        if (!el || el.offsetParent === null) return false;
                        const r = el.getBoundingClientRect();
                        return r.width > 0 && r.height > 0;
                    };
                    const buttons = Array.from(document.querySelectorAll('button, [role="button"]'));
                    const jumpBtn = buttons.find((el) => {
                        if (!isVisible(el)) return false;
                        const label = (
                            (el.getAttribute('aria-label') || '') + ' ' + (el.innerText || '')
                        ).toLowerCase();
                        return (
                            label.includes('jump to bottom')
                            || label.includes('scroll to bottom')
                            || label.includes('new messages')
                        );
                    });
                    if (jumpBtn && typeof jumpBtn.click === 'function') {
                        jumpBtn.click();
                        return {moved: true, method: 'jump_button'};
                    }

                    const root = document.querySelector('main, [role="main"]') || document.body;
                    if (!root) return {moved: false, method: 'none'};

                    let best = null;
                    let bestHeight = 0;
                    const candidates = [root, ...Array.from(root.querySelectorAll('div, section, [role="list"]'))];
                    for (const el of candidates) {
                        const gap = (el.scrollHeight || 0) - (el.clientHeight || 0);
                        if (gap > 40 && el.clientHeight > 120 && el.scrollHeight > bestHeight) {
                            best = el;
                            bestHeight = el.scrollHeight;
                        }
                    }
                    if (!best) return {moved: false, method: 'no_scroller'};

                    const before = best.scrollTop || 0;
                    const target = Math.max(0, best.scrollHeight - best.clientHeight);
                    if (target - before > 8) {
                        best.scrollTop = best.scrollHeight;
                        return {moved: true, method: 'scroll_bottom'};
                    }
                    return {moved: false, method: 'already_at_bottom'};
                }"""
            )
            moved = isinstance(res, dict) and bool(res.get("moved"))
            if moved:
                page.wait_for_timeout(350)
            return moved
        except Exception:
            return False

    def _wait_for_space_dom_ready(
        self,
        page: Any,
        slug: str,
        *,
        attempts: int = 16,
        interval_ms: int = 350,
    ) -> bool:
        """Wait until BOTH location.href and the active visible [role='main'] data-group-id match `slug`.

        Prevents Google Chat SPA race conditions where `location.href` updates immediately via pushState
        while `[role='main']` still displays the outgoing room's messages.
        """
        if not slug:
            return True
        for _ in range(max(1, int(attempts))):
            try:
                state = page.evaluate(
                    """(slug) => {
                        const href = String(location.href || '');
                        const mains = Array.from(document.querySelectorAll('[role="main"]'));
                        const visible = mains.filter((el) => {
                            const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {width: 1, height: 1};
                            return r.width > 0 && r.height > 0 && el.getAttribute('aria-hidden') !== 'true';
                        });
                        const active = visible.length ? visible[visible.length - 1] : (mains[0] || null);
                        const dg = active
                            ? String(
                                active.getAttribute('data-group-id')
                                || active.closest('[data-group-id]')?.getAttribute('data-group-id')
                                || ''
                              ).trim()
                            : '';
                        return {href, dg, hasMain: Boolean(active)};
                    }""",
                    slug,
                )
            except Exception:
                state = None
            if isinstance(state, dict):
                href = str(state.get("href") or "")
                dg = str(state.get("dg") or "")
                href_ok = (not href.startswith("http")) or (slug in href)
                dg_ok = (not dg) or dg.endswith(f"/{slug}") or (slug in dg)
                if href_ok and dg_ok:
                    return True
            else:
                # Mocked/non-dict evaluate result (unit tests) -> fall back to URL check
                href = self._current_page_href(page)
                if (not href.startswith("http")) or (slug in href):
                    return True
            page.wait_for_timeout(interval_ms)
        return False

    def _navigate_web_space(
        self,
        page: Any,
        profile: AccountProfile,
        space_id: str,
        *,
        web_group_id: str = "",
        space_type: str = "",
    ) -> None:
        slug = space_id.replace("spaces/", "").strip()
        if slug and slug in self._current_page_href(page):
            self._wait_for_space_dom_ready(page, slug, attempts=6, interval_ms=250)
            self._soft_refresh_parked_web_space(page)
            return

        group_candidates = [g for g in (web_group_id, f"space/{slug}", f"dm/{slug}", f"room/{slug}") if g]
        if self._spa_click_space(page, slug, group_candidates):
            # Confirm BOTH SPA URL transition AND active [role="main"] data-group-id swap!
            if self._wait_for_space_dom_ready(page, slug, attempts=16, interval_ms=350):
                self._soft_refresh_parked_web_space(page)
                return
            # Do NOT silently return if the SPA click failed to switch to the target space;
            # fall through to direct navigation / verification so we never scrape the wrong room!

        # Hard navigation fallback (only when space isn't present in the live SPA sidebar).
        # Avoid triggering Chrome's native "Leave site?" beforeunload modal on a dirty tab!
        if self._has_unsaved_chat_state(page):
            raise RuntimeError(
                "beforeunload guard: current Google Chat tab has unsaved composer/recording state; "
                "refusing hard reload over dirty tab."
            )
        page.goto(
            f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/app/chat/{slug}",
            wait_until="domcontentloaded",
            timeout=35_000,
        )
        resp_fn = getattr(page, "is_responsive", None)
        if callable(resp_fn) and not resp_fn(timeout=4.0):
            raise RuntimeError("beforeunload modal dialog blocked Google Chat tab navigation.")
        if self._wait_for_space_dom_ready(page, slug, attempts=18, interval_ms=350):
            page.wait_for_timeout(500)
            return
        final_url = self._current_page_href(page)
        if slug and final_url.startswith("http") and slug not in final_url:
            raise RuntimeError(
                f"Refusing to operate on Google Chat space: active tab URL {final_url!r} "
                f"does not match target space {space_id!r}."
            )

    def _ensure_chat_loaded(
        self,
        context: Any,
        page: Any,
        profile: AccountProfile,
        *,
        force_home: bool = False,
        from_live_browser: bool = False,
    ) -> None:
        """Navigate to Google Chat if needed, wait briefly for SPA readiness, and verify authentication."""
        home_url = self._web_url(profile)
        cur_url = self._current_page_href(page) or str(getattr(page, "url", "") or "")
        u_prefix = f"/u/{int(profile.authuser)}"
        on_chat = (
            ("chat.google.com" in cur_url and (u_prefix in cur_url or int(profile.authuser) == 0))
            or ("mail.google.com/chat" in cur_url and (u_prefix in cur_url or int(profile.authuser) == 0))
        ) and "accounts.google.com" not in cur_url
        if force_home or not on_chat:
            if on_chat and force_home and self._has_unsaved_chat_state(page):
                raise RuntimeError(
                    "beforeunload guard: current Google Chat tab has unsaved composer/recording state."
                )
            page.goto(home_url, wait_until="domcontentloaded", timeout=35_000)
            resp_fn = getattr(page, "is_responsive", None)
            if callable(resp_fn) and not resp_fn(timeout=4.0):
                raise RuntimeError("beforeunload modal dialog blocked Google Chat tab navigation.")
            deadline = time.monotonic() + 8.5
            while time.monotonic() < deadline:
                cur_u = str(getattr(page, "url", "") or "")
                if "accounts.google.com" in cur_u:
                    break
                try:
                    ready = page.evaluate(
                        """() => Boolean(
                            document.querySelector('[data-group-id], a[href*="/room/"], a[href*="/dm/"], a[href*="/space/"], div[role="textbox"][contenteditable="true"]')
                        )"""
                    )
                    if ready:
                        break
                except Exception:
                    pass
                page.wait_for_timeout(400)
            page.wait_for_timeout(600)
        self._ensure_web_session_authenticated(
            context,
            page,
            profile,
            from_live_browser=from_live_browser,
        )

    def _space_meta_from_vault(self, profile: AccountProfile, space_id_or_name: str) -> tuple[str, str, str, str]:
        sp_meta = self.vault.resolve_space(space_id_or_name, account=profile.alias)
        raw_meta: dict[str, Any] = {}
        if sp_meta and isinstance(sp_meta.get("raw_json"), str):
            try:
                raw_meta = json.loads(sp_meta["raw_json"])
            except Exception:
                raw_meta = {}
        resolved_id = str((sp_meta or {}).get("space_id") or space_id_or_name)
        web_gid = str(raw_meta.get("web_group_id") or "")
        sp_type = str((sp_meta or {}).get("space_type") or "")
        space_name = str((sp_meta or {}).get("display_name") or resolved_id)
        return resolved_id, web_gid, sp_type, space_name

    def _resolve_live_space_target(
        self,
        context: Any,
        page: Any,
        profile: AccountProfile,
        space_id_or_name: str,
        *,
        from_live_browser: bool = False,
    ) -> tuple[str, str, str, str]:
        """Resolve `(space_id, web_group_id, space_type, display_name)` from vault or live Google Chat sidebar."""
        resolved_id, web_gid, sp_type, space_name = self._space_meta_from_vault(profile, space_id_or_name)
        if web_gid and resolved_id.startswith("spaces/"):
            return resolved_id, web_gid, sp_type, space_name

        # Fallback: extract spaces from the live sidebar (navigating home if sidebar isn't visible yet)
        live_spaces = self._extract_web_spaces(page)
        if not live_spaces:
            self._ensure_chat_loaded(context, page, profile, force_home=True, from_live_browser=from_live_browser)
            live_spaces = self._extract_web_spaces(page)

        vault_by_id = {sp["space_id"]: sp for sp in self._vaulted_web_spaces(profile, limit=200)}
        sanitized_live: list[dict[str, Any]] = []
        for sp in live_spaces:
            sid = str(sp.get("space_id") or "").strip()
            item = dict(sp)
            live_name = str(item.get("display_name") or "").strip()
            known = vault_by_id.get(sid)
            known_name = str((known or {}).get("display_name") or "").strip()
            if is_excluded_space_display_name(live_name):
                if known_name and not is_excluded_space_display_name(known_name):
                    item["display_name"] = known_name
                else:
                    item["display_name"] = ""
            sanitized_live.append(item)
            if not self.policy.is_space_ignored(item):
                self.vault.upsert_space(profile.alias, item, account_email=profile.email)

        candidates = [c for c in (resolved_id, space_id_or_name) if c]
        low_targets = [c.strip().lower() for c in candidates]
        norm_targets = {normalize_space_resource(c).lower() for c in candidates if c.strip()}

        # 1. Exact space_id match
        for sp in sanitized_live:
            sid = str(sp.get("space_id") or "")
            if sid.lower() in norm_targets or sid.lower() in low_targets:
                dname = str(sp.get("display_name") or "").strip()
                if is_excluded_space_display_name(dname):
                    dname = (
                        space_name
                        if space_name and not is_excluded_space_display_name(space_name)
                        else sid
                    )
                return (
                    sid,
                    str(sp.get("web_group_id") or ""),
                    str(sp.get("space_type") or ""),
                    dname or sid,
                )

        # 2. Exact case-insensitive display_name match (never match UI chrome labels)
        for sp in sanitized_live:
            dname = str(sp.get("display_name") or "").strip()
            if is_excluded_space_display_name(dname):
                continue
            if dname.lower() in low_targets:
                sid = str(sp.get("space_id") or "")
                return (
                    sid,
                    str(sp.get("web_group_id") or ""),
                    str(sp.get("space_type") or ""),
                    dname or sid,
                )

        # 3. Substring display_name match (never match UI chrome labels)
        for sp in sanitized_live:
            dname = str(sp.get("display_name") or "").strip()
            if is_excluded_space_display_name(dname):
                continue
            if any(t and t in dname.lower() for t in low_targets):
                sid = str(sp.get("space_id") or "")
                return (
                    sid,
                    str(sp.get("web_group_id") or ""),
                    str(sp.get("space_type") or ""),
                    dname or sid,
                )

        if not resolved_id.startswith("spaces/"):
            raise LookupError(
                f"Space {space_id_or_name!r} was not found in vault or live Google Chat sidebar for {profile.alias!r}."
            )
        safe_space_name = (
            space_name
            if space_name and not is_excluded_space_display_name(space_name)
            else resolved_id
        )
        return resolved_id, web_gid, sp_type, safe_space_name

    def _web_sync_account(
        self,
        profile: AccountProfile,
        *,
        max_spaces: int = 30,
        max_messages_per_space: int = 100,
        download_media: bool = False,
        progress_cb: Callable[[str], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Sync spaces and messages for a `mode='web'` account inside ONE live/fallback browser session."""
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_sync_account_once(
                prof,
                max_spaces=max_spaces,
                max_messages_per_space=max_messages_per_space,
                download_media=download_media,
                progress_cb=progress_cb,
            ),
        )

    def _vaulted_web_spaces(
        self,
        profile: AccountProfile,
        *,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Load known non-ignored vaulted spaces with preserved web routing metadata."""
        rows = self.vault.list_spaces(account=profile.alias, limit=max(1, int(limit)))
        vault_spaces: list[dict[str, Any]] = []
        for row in rows:
            sid = str(row.get("space_id") or "").strip()
            if not sid:
                continue
            raw_meta: dict[str, Any] = {}
            if isinstance(row.get("raw_json"), str):
                try:
                    raw_meta = json.loads(row["raw_json"])
                except Exception:
                    raw_meta = {}
            sp_type = str(row.get("space_type") or raw_meta.get("space_type") or "SPACE")
            slug = sid.replace("spaces/", "").strip()
            default_gid = f"{'dm' if sp_type == 'DIRECT_MESSAGE' else 'space'}/{slug}"
            entry = {
                "space_id": sid,
                "web_group_id": str(raw_meta.get("web_group_id") or default_gid),
                "display_name": str(row.get("display_name") or sid),
                "space_type": sp_type,
            }
            if not self.policy.is_space_ignored(entry):
                vault_spaces.append(entry)
        return vault_spaces

    def _merge_vaulted_web_spaces(
        self,
        live_spaces: list[dict[str, Any]],
        vault_spaces: list[dict[str, Any]],
        *,
        max_spaces: int | None = None,
    ) -> list[dict[str, Any]]:
        """Merge live DOM-scraped spaces with known vaulted spaces.

        Preserves real vaulted display names when narrow/responsive layouts expose
        generic UI chrome labels (e.g. 'Go back', 'Active', 'Away'), and appends
        known vaulted spaces hidden by a collapsed sidebar.
        """
        vault_by_id = {sp["space_id"]: sp for sp in vault_spaces}
        merged: list[dict[str, Any]] = []
        seen: set[str] = set()

        for sp in live_spaces:
            sid = str(sp.get("space_id") or "").strip()
            if not sid or sid in seen:
                continue
            seen.add(sid)
            item = dict(sp)
            known = vault_by_id.get(sid)
            live_name = str(item.get("display_name") or "").strip()
            if known:
                known_name = str(known.get("display_name") or "").strip()
                if is_excluded_space_display_name(live_name):
                    if known_name and not is_excluded_space_display_name(known_name):
                        item["display_name"] = known_name
                    else:
                        item["display_name"] = sid
                if not item.get("web_group_id") and known.get("web_group_id"):
                    item["web_group_id"] = known["web_group_id"]
                if not item.get("space_type") and known.get("space_type"):
                    item["space_type"] = known["space_type"]
            elif is_excluded_space_display_name(live_name):
                item["display_name"] = sid
            merged.append(item)

        for known in vault_spaces:
            sid = known["space_id"]
            if sid not in seen:
                seen.add(sid)
                merged.append(dict(known))

        if max_spaces is not None:
            return merged[: max(1, int(max_spaces))]
        return merged

    def _collect_web_spaces_for_account(
        self,
        context: Any,
        page: Any,
        profile: AccountProfile,
        *,
        from_live_browser: bool,
        max_spaces: int | None = None,
    ) -> list[dict[str, Any]]:
        """Discover live Google Chat spaces safely and merge with known vaulted spaces.

        When the Chrome window is narrow (collapsed sidebar showing 'Go back'),
        `_extract_web_spaces` may see only the active space. We only attempt a
        `force_home=True` reload when the tab has no unsaved composer/voice draft
        state, and we always merge known vaulted spaces so none are skipped.
        """
        live_spaces = self._extract_web_spaces(page)
        vault_limit = max(50, int(max_spaces) * 2) if max_spaces is not None else 100
        vault_spaces = self._vaulted_web_spaces(profile, limit=vault_limit)

        has_generic_label = any(
            is_excluded_space_display_name(sp.get("display_name"))
            for sp in live_spaces
        )
        sidebar_looks_collapsed = (
            (not live_spaces)
            or (len(live_spaces) <= 1 and len(vault_spaces) > len(live_spaces))
            or (len(live_spaces) <= 1 and has_generic_label)
        )

        if sidebar_looks_collapsed and not self._has_unsaved_chat_state(page):
            try:
                self._ensure_chat_loaded(
                    context,
                    page,
                    profile,
                    force_home=True,
                    from_live_browser=from_live_browser,
                )
                refreshed = self._extract_web_spaces(page)
                if refreshed:
                    live_spaces = refreshed
            except WebSessionExpiredError:
                raise
            except Exception:
                if not live_spaces and not vault_spaces:
                    raise

        return self._merge_vaulted_web_spaces(
            live_spaces,
            vault_spaces,
            max_spaces=max_spaces,
        )

    def _web_sync_account_once(
        self,
        profile: AccountProfile,
        *,
        max_spaces: int = 30,
        max_messages_per_space: int = 100,
        download_media: bool = False,
        progress_cb: Callable[[str], None] | None = None,
    ) -> list[dict[str, Any]]:
        if self._is_live_web_profile(profile) and progress_cb is None:
            handled, proxied = self._try_daemon_bridge_execute(
                "sync_account_raw",
                {
                    "account": profile.alias,
                    "max_spaces": int(max_spaces),
                    "max_messages_per_space": int(max_messages_per_space),
                    "download_media": bool(download_media),
                },
                timeout=240.0,
            )
            if handled:
                return list(proxied or [])

        def _op(context: Any, page: Any, transport: str) -> list[dict[str, Any]]:
            from_live = transport in ("twin_bridge", "live_browser_cdp")
            self._ensure_chat_loaded(context, page, profile, from_live_browser=from_live)
            live_cookies = (
                self._collect_web_attachment_cookies(context, page) if download_media else None
            )
            spaces = self._collect_web_spaces_for_account(
                context,
                page,
                profile,
                from_live_browser=from_live,
                max_spaces=max_spaces,
            )
            results: list[dict[str, Any]] = []
            for idx, sp in enumerate(spaces, 1):
                if self.policy.is_space_ignored(sp):
                    continue
                self.vault.upsert_space(profile.alias, sp, account_email=profile.email)
                if progress_cb:
                    try:
                        progress_cb(
                            f"Syncing {profile.alias} ({idx}/{len(spaces)}): {sp['display_name']}…"
                        )
                    except Exception:
                        pass
                try:
                    self._navigate_web_space(
                        page,
                        profile,
                        sp["space_id"],
                        web_group_id=str(sp.get("web_group_id") or ""),
                        space_type=str(sp.get("space_type") or ""),
                    )
                    msgs = self._extract_web_messages(
                        page,
                        profile,
                        sp["space_id"],
                        sp["display_name"],
                        limit=max_messages_per_space,
                    )
                    added = 0
                    edited = 0
                    omitted = 0
                    media_saved = 0
                    max_msg_ms = 0
                    for m in msgs:
                        if self.policy.is_message_ignored(m):
                            omitted += 1
                            continue
                        if int(m.get("create_time_ms") or 0) > max_msg_ms:
                            max_msg_ms = int(m.get("create_time_ms") or 0)
                        media_saved += self._hydrate_or_download_attachments(
                            profile,
                            m,
                            download_media=download_media,
                            cookies=live_cookies,
                        )
                        res = self.vault.upsert_message(profile.alias, m, account_email=profile.email)
                        if res["status"] == "added":
                            added += 1
                        elif res["status"] == "edited":
                            edited += 1
                    synced_at = self.vault.touch_space_synced(
                        profile.alias,
                        sp["space_id"],
                        account_email=profile.email,
                        display_name=sp["display_name"],
                        last_message_ms=max_msg_ms,
                    )
                    results.append(
                        {
                            "account": profile.alias,
                            "space_id": sp["space_id"],
                            "display_name": self.policy.redact_text(sp["display_name"]),
                            "fetched": len(msgs),
                            "added": added,
                            "edited": edited,
                            "ignored_omitted": omitted,
                            "media_saved": media_saved,
                            "synced_at": synced_at,
                        }
                    )
                except Exception as exc:
                    results.append(
                        {
                            "account": profile.alias,
                            "space_id": sp["space_id"],
                            "error": str(exc),
                        }
                    )
            self._persist_context_cookies(context, profile)
            return results

        return self._run_web_page(
            profile,
            _op,
            status_text=f"Syncing {profile.alias}…",
            allow_fresh_tab_retry=True,
        )

    def _web_fast_probe_account(
        self,
        profile: AccountProfile,
        *,
        hot_spaces: list[str] | tuple[str, ...] = (),
        force_all: bool = False,
        max_spaces: int = 30,
        max_messages_per_space: int = 30,
        sync_changed_only: bool = True,
        download_media: bool = False,
        snapshot_path: Path | str | None = None,
    ) -> dict[str, Any]:
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_fast_probe_account_once(
                prof,
                hot_spaces=list(hot_spaces or ()),
                force_all=force_all,
                max_spaces=max_spaces,
                max_messages_per_space=max_messages_per_space,
                sync_changed_only=sync_changed_only,
                download_media=download_media,
                snapshot_path=snapshot_path,
            ),
        )

    def _web_fast_probe_account_once(
        self,
        profile: AccountProfile,
        *,
        hot_spaces: list[str] | tuple[str, ...] = (),
        force_all: bool = False,
        max_spaces: int = 30,
        max_messages_per_space: int = 30,
        sync_changed_only: bool = True,
        download_media: bool = False,
        snapshot_path: Path | str | None = None,
    ) -> dict[str, Any]:
        if self._is_live_web_profile(profile) and snapshot_path is None:
            handled, proxied = self._try_daemon_bridge_execute(
                "fast_probe_raw",
                {
                    "account": profile.alias,
                    "hot_spaces": list(hot_spaces or ()),
                    "force_all": bool(force_all),
                    "max_spaces": int(max_spaces),
                    "max_messages_per_space": int(max_messages_per_space),
                    "sync_changed_only": bool(sync_changed_only),
                    "download_media": bool(download_media),
                },
                timeout=180.0,
            )
            if handled and isinstance(proxied, dict):
                return dict(proxied)

        snap_file = (
            Path(snapshot_path).expanduser()
            if snapshot_path is not None
            else default_probe_snapshot_path(self.store.state_dir, profile.alias)
        )
        prev_snaps = load_probe_snapshots(snap_file)
        t0 = time.monotonic()

        def _op(context: Any, page: Any, transport: str) -> dict[str, Any]:
            from_live = transport in ("twin_bridge", "live_browser_cdp")
            self._ensure_chat_loaded(context, page, profile, from_live_browser=from_live)
            live_cookies = (
                self._collect_web_attachment_cookies(context, page) if download_media else None
            )
            all_spaces = [
                sp
                for sp in self._collect_web_spaces_for_account(
                    context,
                    page,
                    profile,
                    from_live_browser=from_live,
                    max_spaces=max_spaces,
                )
                if not self.policy.is_space_ignored(sp)
            ]

            probe: dict[str, Any] | None
            try:
                raw_probe = page.evaluate(
                    SIDEBAR_PROBE_JS,
                    {"specs": build_sidebar_probe_specs(all_spaces)},
                )
                probe = raw_probe if isinstance(raw_probe, dict) else None
            except Exception:
                probe = None

            selected, skipped, probe_meta = plan_spaces_to_scan(
                all_spaces,
                probe,
                prev_snaps,
                hot_spaces=hot_spaces,
                force_all=force_all,
            )

            next_snaps: dict[str, dict[str, Any]] = {k: dict(v) for k, v in prev_snaps.items()}
            checked_ids: list[str] = []
            skipped_ids: list[str] = [str(sp.get("space_id") or "") for sp in skipped if sp.get("space_id")]
            changed_ids: list[str] = []
            synced_spaces: list[dict[str, Any]] = []
            errors: list[dict[str, Any]] = []
            any_changed = False
            any_new_badges = False
            checked_now = now_iso()

            for sp in selected:
                sid = str(sp.get("space_id") or "")
                dname = str(sp.get("display_name") or sid)
                slug = sid.replace("spaces/", "").strip()
                scan_reasons = list(sp.get("_scan_reasons") or [])
                prev_entry = prev_snaps.get(sid) or {}
                checked_ids.append(sid)

                try:
                    prev_prefix = ""
                    try:
                        p_res = page.evaluate(
                            "() => { const m = document.querySelector('[role=\"main\"]'); return m ? String(m.innerText || '').slice(0, 300) : ''; }"
                        )
                        if isinstance(p_res, str):
                            prev_prefix = p_res
                    except Exception:
                        prev_prefix = ""

                    self.vault.upsert_space(profile.alias, sp, account_email=profile.email)
                    self._navigate_web_space(
                        page,
                        profile,
                        sid,
                        web_group_id=str(sp.get("web_group_id") or ""),
                        space_type=str(sp.get("space_type") or ""),
                    )

                    tail_snap: dict[str, Any] | None = None
                    try:
                        raw_tail = page.evaluate(
                            EXTRACT_SPACE_TAIL_JS,
                            {"slug": slug, "prevPrefix": prev_prefix},
                        )
                        if isinstance(raw_tail, dict):
                            tail_snap = raw_tail
                    except Exception:
                        tail_snap = None

                    if tail_snap is not None and not tail_snap.get("ready"):
                        next_snaps[sid] = {
                            **prev_entry,
                            "name": dname,
                            "title": str(tail_snap.get("title") or prev_entry.get("title") or ""),
                            "changed": False,
                            "badges_changed": False,
                            "stale": True,
                            "checked_at": checked_now,
                        }
                        continue

                    cur_hash = prev_entry.get("hash", "")
                    cur_badges = sorted(set((tail_snap or {}).get("unread_badges") or []))
                    old_badges = sorted(set(prev_entry.get("unread_badges") or []))
                    badges_changed = bool(
                        cur_badges != old_badges and any(b for b in cur_badges if b not in old_badges)
                    )
                    if badges_changed:
                        any_new_badges = True

                    tail_text = str((tail_snap or {}).get("tail") or "")
                    if tail_snap is not None:
                        cur_hash = compute_delta_hash(tail_text)
                    old_hash = str(prev_entry.get("hash") or "")
                    changed = bool(old_hash and cur_hash and cur_hash != old_hash)
                    cold_cache = not bool(old_hash)
                    if changed:
                        any_changed = True
                        changed_ids.append(sid)

                    should_sync = (
                        (not sync_changed_only)
                        or tail_snap is None
                        or changed
                        or cold_cache
                        or badges_changed
                        or ("unread" in scan_reasons)
                    )

                    entry_summary: dict[str, Any] = {
                        "space_id": sid,
                        "label": self.policy.redact_text(dname),
                        "reasons": scan_reasons,
                        "changed": changed,
                        "badges_changed": badges_changed,
                        "cold_cache": cold_cache,
                        "synced": False,
                        "fetched": 0,
                        "added": 0,
                        "edited": 0,
                    }

                    if should_sync:
                        msgs = self._extract_web_messages(
                            page,
                            profile,
                            sid,
                            dname,
                            limit=max_messages_per_space,
                        )
                        added = 0
                        edited = 0
                        omitted = 0
                        media_saved = 0
                        max_msg_ms = 0
                        for m in msgs:
                            if self.policy.is_message_ignored(m):
                                omitted += 1
                                continue
                            if int(m.get("create_time_ms") or 0) > max_msg_ms:
                                max_msg_ms = int(m.get("create_time_ms") or 0)
                            media_saved += self._hydrate_or_download_attachments(
                                profile,
                                m,
                                download_media=download_media,
                                cookies=live_cookies,
                            )
                            res = self.vault.upsert_message(profile.alias, m, account_email=profile.email)
                            if res["status"] == "added":
                                added += 1
                            elif res["status"] == "edited":
                                edited += 1
                        synced_at = self.vault.touch_space_synced(
                            profile.alias,
                            sid,
                            account_email=profile.email,
                            display_name=dname,
                            last_message_ms=max_msg_ms,
                        )
                        if (added > 0 or edited > 0) and sid not in changed_ids:
                            changed_ids.append(sid)
                            any_changed = True
                        entry_summary.update(
                            {
                                "synced": True,
                                "fetched": len(msgs),
                                "added": added,
                                "edited": edited,
                                "ignored_omitted": omitted,
                                "media_saved": media_saved,
                                "synced_at": synced_at,
                            }
                        )

                    next_snaps[sid] = {
                        "name": dname,
                        "title": str((tail_snap or {}).get("title") or ""),
                        "hash": cur_hash,
                        "changed": changed,
                        "badges_changed": badges_changed,
                        "unread_badges": cur_badges,
                        "tail": tail_text[-1200:] if tail_text else str(prev_entry.get("tail") or ""),
                        "checked_at": checked_now,
                    }
                    synced_spaces.append(entry_summary)
                except Exception as exc:
                    errors.append({"space_id": sid, "label": self.policy.redact_text(dname), "error": str(exc)})

            for sp in skipped:
                sid = str(sp.get("space_id") or "")
                if not sid:
                    continue
                prev_entry = prev_snaps.get(sid) or {}
                next_snaps[sid] = {
                    **prev_entry,
                    "name": str(sp.get("display_name") or prev_entry.get("name") or sid),
                    "changed": False,
                    "badges_changed": False,
                    "skipped_dormant": True,
                    "checked_at": checked_now,
                }

            self._persist_context_cookies(context, profile)
            try:
                save_probe_snapshots(snap_file, next_snaps)
            except Exception:
                pass

            elapsed = round(time.monotonic() - t0, 2)
            return {
                "status": "ok" if (synced_spaces or not errors) else "error",
                "account": profile.alias,
                "mode": profile.mode,
                "transport": transport,
                "checked_at": checked_now,
                "elapsed_seconds": elapsed,
                "snapshot_path": str(snap_file),
                "sidebar_probe": probe_meta,
                "checked_spaces": checked_ids,
                "skipped_spaces": skipped_ids,
                "changed_spaces": changed_ids,
                "synced_spaces": synced_spaces,
                "unseen_incoming": [],
                "unseen_ids": [],
                "any_changed": any_changed,
                "new_activity": bool(any_changed or any_new_badges),
                "any_new_badges": any_new_badges,
                "errors": errors,
            }

        return self._run_web_page(
            profile,
            _op,
            status_text=f"Fast-probing {profile.alias}…",
            allow_fresh_tab_retry=True,
        )

    def _ensure_web_session_authenticated(
        self,
        context: Any,
        page: Any,
        profile: AccountProfile,
        *,
        from_live_browser: bool = False,
    ) -> None:
        """Detect expired/signed-out Google Chat web sessions (accounts.google.com redirect or missing SAPISID)."""
        cur_url = str(getattr(page, "url", "") or "")
        cookies = context.cookies(["https://chat.google.com", "https://mail.google.com", "https://google.com"])
        cmap = {c.get("name"): c.get("value") for c in (cookies or []) if isinstance(c, dict) and c.get("name")}
        if "accounts.google.com" in cur_url or not any(k in cmap for k in SAPISID_COOKIE_NAMES):
            raise WebSessionExpiredError(
                f"Google Chat web session for account {profile.alias!r} appears expired or signed out. "
                f"Reconnect interactively via https://roshi.chat.local/setup?reason=reauth&account={profile.alias} or "
                f"`connect_account(alias={profile.alias!r}, mode='web', headless=False)`.",
                from_live_browser=from_live_browser,
            )

    def _run_with_web_session_retry(
        self,
        profile: AccountProfile,
        operation: Callable[[AccountProfile], _T],
    ) -> _T:
        """Run a web-mode operation; if session expired in isolated fallback, refresh once and retry."""
        try:
            return operation(profile)
        except WebSessionExpiredError as first_exc:
            if getattr(first_exc, "from_live_browser", False):
                raise PermissionError(str(first_exc)) from first_exc
            try:
                refresh_web_session(self.store, profile, timeout_seconds=45)
            except Exception as exc:
                raise PermissionError(
                    f"Google Chat web session for account {profile.alias!r} expired and silent headless refresh "
                    f"failed ({exc}). Reconnect interactively via https://roshi.chat.local/setup?reason=reauth&account={profile.alias} or "
                    f"`connect_account(alias={profile.alias!r}, mode='web', headless=False)`."
                ) from exc
            try:
                refreshed_profile = self.store.get_account(profile.alias)
            except Exception:
                refreshed_profile = profile
            return operation(refreshed_profile)

    def _web_list_spaces(self, profile: AccountProfile) -> list[dict[str, Any]]:
        return self._run_with_web_session_retry(profile, self._web_list_spaces_once)

    def _web_list_spaces_once(self, profile: AccountProfile) -> list[dict[str, Any]]:
        if self._is_live_web_profile(profile):
            handled, proxied = self._try_daemon_bridge_execute(
                "list_spaces_raw",
                {"account": profile.alias},
                timeout=120.0,
            )
            if handled:
                return list(proxied or [])

        def _op(context: Any, page: Any, transport: str) -> list[dict[str, Any]]:
            from_live = transport in ("twin_bridge", "live_browser_cdp")
            self._ensure_chat_loaded(context, page, profile, from_live_browser=from_live)
            spaces = self._collect_web_spaces_for_account(
                context,
                page,
                profile,
                from_live_browser=from_live,
            )
            self._persist_context_cookies(context, profile)
            return spaces

        return self._run_web_page(
            profile,
            _op,
            status_text=f"Listing spaces for {profile.alias}…",
            allow_fresh_tab_retry=True,
        )

    def _web_fetch_messages(
        self, profile: AccountProfile, space_id: str, space_name: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_fetch_messages_once(prof, space_id, space_name, limit=limit),
        )

    def _web_fetch_messages_once(
        self, profile: AccountProfile, space_id: str, space_name: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        if self._is_live_web_profile(profile):
            handled, proxied = self._try_daemon_bridge_execute(
                "fetch_messages_raw",
                {
                    "account": profile.alias,
                    "space_id": space_id,
                    "space_name": space_name,
                    "limit": int(limit),
                },
                timeout=120.0,
            )
            if handled:
                return list(proxied or [])

        def _op(context: Any, page: Any, transport: str) -> list[dict[str, Any]]:
            from_live = transport in ("twin_bridge", "live_browser_cdp")
            self._ensure_chat_loaded(context, page, profile, from_live_browser=from_live)
            resolved_id, web_gid, sp_type, resolved_name = self._resolve_live_space_target(
                context,
                page,
                profile,
                space_id,
                from_live_browser=from_live,
            )
            self._navigate_web_space(
                page,
                profile,
                resolved_id,
                web_group_id=web_gid,
                space_type=sp_type,
            )
            messages = self._extract_web_messages(
                page,
                profile,
                resolved_id,
                space_name or resolved_name,
                limit=limit,
            )
            self._persist_context_cookies(context, profile)
            return messages

        target_space_url: str | None = None
        if space_id.startswith("spaces/"):
            slug = space_id.replace("spaces/", "").strip()
            if slug:
                target_space_url = f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/app/chat/{slug}"

        return self._run_web_page(
            profile,
            _op,
            target_url=target_space_url,
            status_text=f"Reading {space_name or space_id}…",
            allow_fresh_tab_retry=True,
        )

    @staticmethod
    def _current_page_href(page: Any) -> str:
        try:
            href = page.evaluate("() => String(location.href || '')")
            if isinstance(href, str) and href:
                return href
        except Exception:
            pass
        return str(getattr(page, "url", "") or "")

    def _assert_space_url_loaded(
        self,
        page: Any,
        profile: AccountProfile,
        space_id: str,
        *,
        web_group_id: str = "",
        space_type: str = "",
    ) -> str:
        """Ensure the active Google Chat tab URL actually contains the target space slug."""
        slug = space_id.replace("spaces/", "").strip()
        if not slug:
            return self._current_page_href(page)
        for _ in range(10):
            cur = self._current_page_href(page)
            if slug in cur:
                return cur
            page.wait_for_timeout(400)

        # Direct URL fallback if sidebar click did not update location.href
        page.goto(
            f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/app/chat/{slug}",
            wait_until="domcontentloaded",
            timeout=35_000,
        )
        for _ in range(12):
            cur = self._current_page_href(page)
            if slug in cur:
                page.wait_for_timeout(800)
                return cur
            page.wait_for_timeout(500)

        final_url = self._current_page_href(page)
        raise RuntimeError(
            f"Refusing to operate on Google Chat space: active tab URL {final_url!r} "
            f"does not match target space {space_id!r}."
        )

    def _web_send_message(self, profile: AccountProfile, space_id: str, text: str) -> dict[str, Any]:
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_send_message_once(prof, space_id, text),
        )

    def _web_send_message_once(self, profile: AccountProfile, space_id: str, text: str) -> dict[str, Any]:
        if self._is_live_web_profile(profile):
            handled, proxied = self._try_daemon_bridge_execute(
                "send_message_raw",
                {
                    "account": profile.alias,
                    "space_id": space_id,
                    "text": text,
                },
                timeout=120.0,
            )
            if handled:
                return dict(proxied or {})

        text = normalize_web_markdown_bold(text) if text else text

        def _op(context: Any, page: Any, transport: str) -> tuple[str, str, str, bool, int, list[dict[str, Any]], dict[str, Any]]:
            from_live = transport in ("twin_bridge", "live_browser_cdp")
            self._ensure_chat_loaded(context, page, profile, from_live_browser=from_live)
            resolved_id, web_gid, sp_type, resolved_name = self._resolve_live_space_target(
                context,
                page,
                profile,
                space_id,
                from_live_browser=from_live,
            )
            self._navigate_web_space(
                page,
                profile,
                resolved_id,
                web_group_id=web_gid,
                space_type=sp_type,
            )
            self._assert_space_url_loaded(
                page,
                profile,
                resolved_id,
                web_group_id=web_gid,
                space_type=sp_type,
            )
            slug = resolved_id.replace("spaces/", "").strip()
            box = page.locator('div[role="textbox"][contenteditable="true"]').last
            box.wait_for(state="visible", timeout=20_000)

            # Capture baseline trailing DOM messages before typing/sending so post-send
            # confirmation proves a NEW message rendered (never false-positives on stale duplicates).
            pre_send_snapshot = snapshot_tail_messages(page, slug=slug)

            def _wait_and_click_send_button() -> tuple[bool, tuple[int, int] | None]:
                coords: tuple[int, int] | None = None
                for _ in range(5):
                    page.wait_for_timeout(300)
                    try:
                        btn_res = page.evaluate(CLICK_SEND_BUTTON_JS)
                    except Exception:
                        btn_res = None
                    if isinstance(btn_res, dict):
                        bx = int(btn_res.get("x") or 0)
                        by = int(btn_res.get("y") or 0)
                        if bx > 0 and by > 0:
                            coords = (bx, by)
                        if btn_res.get("clicked"):
                            return True, coords
                return False, coords

            send_method = "clipboard_paste"
            sent_via_paste = False
            compose_cleared = False
            remaining_len = -1
            btn_coords: tuple[int, int] | None = None
            mentions_used: list[dict[str, Any]] = []

            if "@" in text:
                try:
                    m_res = compose_message_with_native_mentions(
                        page,
                        text,
                        slug=slug,
                        state_dir=self.store.state_dir,
                    )
                    if isinstance(m_res, dict) and m_res.get("used_native_mentions") and int(m_res.get("len") or 0) > 0:
                        mentions_used = list(m_res.get("mentions") or [])
                        send_method = "native_mentions"
                        clicked, btn_coords = _wait_and_click_send_button()
                        if not clicked:
                            page.keyboard.press("Enter")
                        sent_via_paste = True
                        compose_cleared, remaining_len = poll_compose_cleared(page, attempts=5, interval_ms=500)
                except RuntimeError:
                    raise
                except Exception:
                    mentions_used = []
                    sent_via_paste = False

            plain_text = strip_mention_brackets(text) if text else text

            if not sent_via_paste:
                try:
                    pasted = page.evaluate(
                        build_clipboard_paste_js(),
                        {"slug": slug, "text": plain_text},
                    )
                    if isinstance(pasted, dict) and pasted.get("reason") == "wrong_space_url":
                        raise RuntimeError(
                            f"Refusing to send: active tab URL {pasted.get('url')!r} does not match target space {resolved_id!r}."
                        )
                    if isinstance(pasted, dict) and pasted.get("ok") and int(pasted.get("len") or 0) > 0:
                        clicked, btn_coords = _wait_and_click_send_button()
                        if not clicked:
                            page.keyboard.press("Enter")
                        sent_via_paste = True
                        compose_cleared, remaining_len = poll_compose_cleared(page, attempts=5, interval_ms=500)
                except RuntimeError:
                    raise
                except Exception:
                    sent_via_paste = False

            # Stage 1 retry: if compose populated but Wiz ignored synthetic click/Enter,
            # use trusted CDP userGesture click / CDP mouse click / trusted CDP Enter.
            if sent_via_paste and not compose_cleared:
                try:
                    trusted = dispatch_trusted_web_send(page, btn_coords=btn_coords)
                    if trusted.get("cleared"):
                        compose_cleared, remaining_len = True, 0
                    else:
                        compose_cleared, remaining_len = poll_compose_cleared(page, attempts=4, interval_ms=500)
                    if compose_cleared:
                        send_method = f"{send_method}+trusted_cdp"
                except Exception:
                    pass

            # Stage 2 fallback: replace compose text via fill/insertText and retry send.
            if not compose_cleared:
                send_method = "fallback_fill"
                try:
                    box.click()
                except Exception:
                    pass
                filled_ok = False
                try:
                    box.fill(plain_text)
                    filled_ok = True
                except Exception:
                    filled_ok = False
                if not filled_ok:
                    page.evaluate(
                        """(msg) => {
                            const boxes = Array.from(document.querySelectorAll('div[role="textbox"][contenteditable="true"]'));
                            const el = boxes[boxes.length - 1];
                            if (!el) throw new Error('Composer textbox not found');
                            el.focus();
                            document.execCommand('selectAll', false, null);
                            const ok = document.execCommand('insertText', false, msg);
                            if (!ok) {
                                el.textContent = msg;
                                el.dispatchEvent(new InputEvent('input', { bubbles: true, data: msg, inputType: 'insertText' }));
                            }
                        }""",
                        plain_text,
                    )
                clicked, btn_coords = _wait_and_click_send_button()
                if not clicked:
                    page.keyboard.press("Enter")
                compose_cleared, remaining_len = poll_compose_cleared(page, attempts=5, interval_ms=500)
                if not compose_cleared:
                    try:
                        trusted = dispatch_trusted_web_send(page, btn_coords=btn_coords)
                        if trusted.get("cleared"):
                            compose_cleared, remaining_len = True, 0
                        else:
                            compose_cleared, remaining_len = poll_compose_cleared(page, attempts=4, interval_ms=500)
                        if compose_cleared:
                            send_method = "fallback_fill+trusted_cdp"
                    except Exception:
                        pass

            confirm_res: dict[str, Any] = {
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
            if compose_cleared:
                anchors = build_send_match_anchors(text, mentions=mentions_used)
                confirm_res = poll_sent_message_confirmed(
                    page,
                    slug=slug,
                    anchors=anchors,
                    pre_snapshot=pre_send_snapshot,
                    attempts=10,
                    interval_ms=600,
                    soft_refresh_cb=self._soft_refresh_parked_web_space,
                    retry_failed_send=True,
                )

            self._persist_context_cookies(context, profile)
            return resolved_id, resolved_name, send_method, compose_cleared, remaining_len, mentions_used, confirm_res

        resolved_id, space_name, send_method, compose_cleared, remaining_len, mentions_used, confirm_res = self._run_web_page(
            profile,
            _op,
            status_text=f"Sending to {space_id}…",
        )

        if not compose_cleared:
            raise RuntimeError(
                f"Google Chat web send did not confirm delivery for {resolved_id} "
                f"(compose box still contains {remaining_len} chars after retries via {send_method}). "
                f"The message was NOT marked sent and may still be sitting as an unsent draft in the compose box."
            )

        if not confirm_res.get("confirmed"):
            raise RuntimeError(
                f"Google Chat web send could not confirm delivery for {resolved_id}: "
                f"compose box cleared via {send_method}, but the sent message did not appear in the live message list "
                f"(checked={confirm_res.get('checked')}, send_error={confirm_res.get('send_error')}, "
                f"pending={confirm_res.get('pending')}, wrong_space={confirm_res.get('wrong_space')}, "
                f"retry_attempted={confirm_res.get('retry_attempted')}, "
                f"matches={confirm_res.get('matching_count')}/{confirm_res.get('pre_matching_count')}). "
                f"The message was NOT marked sent in the local vault; inspect the live thread before retrying "
                f"to avoid duplicate sends."
            )

        ts_ms = int(time.time() * 1000)
        dom_mid = str(confirm_res.get("matched_message_id") or "").strip()
        if dom_mid:
            confirmed_mid = dom_mid if dom_mid.startswith("spaces/") else f"{resolved_id}/messages/{dom_mid}"
        else:
            confirmed_mid = f"{resolved_id}/messages/web_sent_{ts_ms}"

        sent_msg = {
            "account": profile.alias,
            "account_email": profile.email,
            "space_id": resolved_id,
            "space_name": space_name,
            "message_id": confirmed_mid,
            "thread_id": "",
            "sender_id": profile.email or profile.alias,
            "sender_name": profile.email or profile.alias,
            "sender_email": profile.email,
            "sender_type": "HUMAN",
            "is_outgoing": True,
            "create_time": now_iso(),
            "create_time_ms": ts_ms,
            "last_update_time": "",
            "text": text,
            "formatted_text": text,
            "mentions": mentions_used,
            "reactions": [],
            "attachments": [],
            "cards": [],
        }
        self.vault.upsert_message(profile.alias, sent_msg, account_email=profile.email)
        return {
            "dry_run": False,
            "status": "sent_via_web",
            "account": profile.alias,
            "space_id": resolved_id,
            "space_name": self.policy.redact_text(space_name),
            "send_method": send_method,
            "compose_cleared": compose_cleared,
            "render_confirmed": True,
            "confirmed_message_id": confirmed_mid,
            "send_confirmation": confirm_res,
            "message": self.policy.redact_message(sent_msg)[0],
        }

    def _web_send_voice_message(
        self,
        profile: AccountProfile,
        space_id: str,
        audio_path: Path,
        *,
        text: str = "",
        synthesized_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_send_voice_message_once(
                prof,
                space_id,
                audio_path,
                text=text,
                synthesized_meta=synthesized_meta,
            ),
        )

    def _web_send_voice_message_once(
        self,
        profile: AccountProfile,
        space_id: str,
        audio_path: Path,
        *,
        text: str = "",
        synthesized_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self._is_live_web_profile(profile):
            handled, proxied = self._try_daemon_bridge_execute(
                "send_voice_message_raw",
                {
                    "account": profile.alias,
                    "space_id": space_id,
                    "audio_path": str(audio_path),
                    "text": text,
                    "synthesized_meta": synthesized_meta,
                },
                timeout=240.0,
            )
            if handled:
                return dict(proxied or {})

        def _op(context: Any, page: Any, transport: str) -> dict[str, Any]:
            from_live = transport in ("twin_bridge", "live_browser_cdp")
            self._ensure_chat_loaded(context, page, profile, from_live_browser=from_live)
            resolved_id, web_gid, sp_type, resolved_name = self._resolve_live_space_target(
                context,
                page,
                profile,
                space_id,
                from_live_browser=from_live,
            )
            self._navigate_web_space(
                page,
                profile,
                resolved_id,
                web_group_id=web_gid,
                space_type=sp_type,
            )
            self._assert_space_url_loaded(
                page,
                profile,
                resolved_id,
                web_group_id=web_gid,
                space_type=sp_type,
            )
            slug = resolved_id.replace("spaces/", "").strip()
            voice_res = send_native_voice_on_page(
                page,
                slug,
                audio_path,
                account=profile.alias,
                space_id=resolved_id,
                space_name=self.policy.redact_text(resolved_name),
            )
            self._persist_context_cookies(context, profile)
            voice_res["transport"] = transport
            voice_res["raw_space_name"] = resolved_name
            return voice_res

        voice_res = self._run_web_page(
            profile,
            _op,
            status_text=f"Sending voice message to {space_id}…",
        )
        raw_space_name = str(voice_res.pop("raw_space_name", space_id))
        if voice_res.get("status") != "sent_voice_via_web":
            return voice_res

        resolved_id = str(voice_res.get("space_id") or space_id)
        dur = float(voice_res.get("duration_seconds") or 0.0)
        ts_ms = int(time.time() * 1000)
        summary_text = f"[Voice message ({dur:.1f}s)]" + (f" {text.strip()}" if text.strip() else "")
        sent_msg = {
            "account": profile.alias,
            "account_email": profile.email,
            "space_id": resolved_id,
            "space_name": raw_space_name,
            "message_id": f"{resolved_id}/messages/web_voice_{ts_ms}",
            "thread_id": "",
            "sender_id": profile.email or profile.alias,
            "sender_name": profile.email or profile.alias,
            "sender_email": profile.email,
            "sender_type": "HUMAN",
            "is_outgoing": True,
            "create_time": now_iso(),
            "create_time_ms": ts_ms,
            "last_update_time": "",
            "text": summary_text,
            "formatted_text": summary_text,
            "mentions": [],
            "reactions": [],
            "attachments": [
                {
                    "index": 0,
                    "name": audio_path.name,
                    "content_name": audio_path.name,
                    "content_type": mimetypes.guess_type(str(audio_path))[0] or "audio/mpeg",
                    "local_path": str(audio_path),
                }
            ],
            "cards": [],
        }
        self.vault.upsert_message(profile.alias, sent_msg, account_email=profile.email)
        voice_res["audio_path"] = str(audio_path)
        voice_res["synthesized_from_text"] = bool(synthesized_meta is not None)
        if synthesized_meta:
            voice_res["speech"] = synthesized_meta
        voice_res["message"] = self.policy.redact_message(sent_msg)[0]
        return voice_res

    def _web_download_voice_message(
        self,
        profile: AccountProfile,
        space_id: str,
        *,
        play_index: int = -1,
        output_path: str | Path | None = None,
        message_id: str | None = None,
    ) -> dict[str, Any]:
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_download_voice_message_once(
                prof,
                space_id,
                play_index=play_index,
                output_path=output_path,
                message_id=message_id,
            ),
        )

    def _web_download_voice_message_once(
        self,
        profile: AccountProfile,
        space_id: str,
        *,
        play_index: int = -1,
        output_path: str | Path | None = None,
        message_id: str | None = None,
    ) -> dict[str, Any]:
        if self._is_live_web_profile(profile):
            handled, proxied = self._try_daemon_bridge_execute(
                "download_voice_message_raw",
                {
                    "account": profile.alias,
                    "space_id": space_id,
                    "play_index": int(play_index),
                    "output_path": str(output_path) if output_path else None,
                    "message_id": message_id,
                },
                timeout=120.0,
            )
            if handled:
                return dict(proxied or {})

        def _op(context: Any, page: Any, transport: str) -> dict[str, Any]:
            from_live = transport in ("twin_bridge", "live_browser_cdp")
            self._ensure_chat_loaded(context, page, profile, from_live_browser=from_live)
            resolved_id, web_gid, sp_type, resolved_name = self._resolve_live_space_target(
                context,
                page,
                profile,
                space_id,
                from_live_browser=from_live,
            )
            self._navigate_web_space(
                page,
                profile,
                resolved_id,
                web_group_id=web_gid,
                space_type=sp_type,
            )
            self._assert_space_url_loaded(
                page,
                profile,
                resolved_id,
                web_group_id=web_gid,
                space_type=sp_type,
            )
            dl = capture_and_download_voice_on_page(
                context,
                page,
                play_index=play_index,
            )
            self._persist_context_cookies(context, profile)
            dl["resolved_id"] = resolved_id
            dl["resolved_name"] = resolved_name
            dl["transport"] = transport
            return dl

        dl = self._run_web_page(
            profile,
            _op,
            status_text=f"Capturing voice audio in {space_id}…",
            allow_fresh_tab_retry=True,
        )
        resolved_id = str(dl["resolved_id"])
        resolved_name = str(dl["resolved_name"])
        ext = str(dl["extension"] or ".mp3")
        ts_ms = int(time.time() * 1000)
        eff_msg_id = message_id or f"{resolved_id}/messages/web_voice_dl_{ts_ms}"
        file_name = f"voice_message_{ts_ms}{ext}"

        rec = self.vault.record_attachment_file(
            account=profile.alias,
            space_id=resolved_id,
            message_id=eff_msg_id,
            attachment_index=0,
            resource_name=f"web_voice:{resolved_id}:{dl['clicked_index']}",
            file_name=file_name,
            content_type=str(dl["content_type"] or "audio/mpeg"),
            data=bytes(dl["data"]),
        )
        final_path = Path(rec["local_path"])
        if output_path:
            dest = Path(output_path).expanduser().resolve()
            if dest.is_dir():
                dest = dest / final_path.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(bytes(dl["data"]))
            final_path = dest

        return {
            "status": "downloaded",
            "account": profile.alias,
            "space_id": resolved_id,
            "space_name": self.policy.redact_text(resolved_name),
            "message_id": eff_msg_id,
            "path": str(final_path),
            "vault_path": str(rec["local_path"]),
            "sha256": rec["sha256"],
            "size_bytes": rec["size_bytes"],
            "content_type": str(dl["content_type"] or "audio/mpeg"),
            "play_count": int(dl.get("play_count") or 0),
            "clicked_index": int(dl.get("clicked_index") or 0),
            "transport": str(dl.get("transport") or ""),
        }

    def _run_web_space_action(
        self,
        profile: AccountProfile,
        space_id: str,
        page_fn: Callable[[Any, str, str], dict[str, Any]],
        *,
        status_text: str,
        allow_fresh_tab_retry: bool = False,
    ) -> dict[str, Any]:
        """Navigate to `space_id` in web mode, wait for message DOM mount, and invoke `page_fn(page, space_id, space_name)`."""

        def _op(context: Any, page: Any, transport: str) -> dict[str, Any]:
            from_live = transport in ("twin_bridge", "live_browser_cdp")
            self._ensure_chat_loaded(context, page, profile, from_live_browser=from_live)
            resolved_id, web_gid, sp_type, resolved_name = self._resolve_live_space_target(
                context,
                page,
                profile,
                space_id,
                from_live_browser=from_live,
            )
            self._navigate_web_space(
                page,
                profile,
                resolved_id,
                web_group_id=web_gid,
                space_type=sp_type,
            )
            self._assert_space_url_loaded(
                page,
                profile,
                resolved_id,
                web_group_id=web_gid,
                space_type=sp_type,
            )
            for _ in range(12):
                try:
                    has_msgs = page.evaluate(
                        "() => Boolean(document.querySelector('[data-message-id], c-wiz[data-topic-id], [data-created-timestamp], [role=\"listitem\"]'))"
                    )
                    if has_msgs:
                        break
                except Exception:
                    break
                page.wait_for_timeout(250)

            out = dict(page_fn(page, resolved_id, resolved_name) or {})
            out["space_id"] = resolved_id
            out["space_name"] = self.policy.redact_text(resolved_name)
            out["transport"] = transport
            self._persist_context_cookies(context, profile)
            return out

        target_space_url: str | None = None
        if space_id.startswith("spaces/"):
            slug = space_id.replace("spaces/", "").strip()
            if slug:
                target_space_url = f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/app/chat/{slug}"

        return self._run_web_page(
            profile,
            _op,
            target_url=target_space_url,
            status_text=status_text,
            allow_fresh_tab_retry=allow_fresh_tab_retry,
        )

    def _web_list_reactions(
        self,
        profile: AccountProfile,
        space_id: str,
        *,
        message_id: str = "",
        text_match: str = "",
        sender_match: str = "",
    ) -> dict[str, Any]:
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_list_reactions_once(
                prof,
                space_id,
                message_id=message_id,
                text_match=text_match,
                sender_match=sender_match,
            ),
        )

    def _web_list_reactions_once(
        self,
        profile: AccountProfile,
        space_id: str,
        *,
        message_id: str = "",
        text_match: str = "",
        sender_match: str = "",
    ) -> dict[str, Any]:
        if self._is_live_web_profile(profile):
            handled, proxied = self._try_daemon_bridge_execute(
                "list_reactions_raw",
                {
                    "account": profile.alias,
                    "space_id": space_id,
                    "message_id": message_id,
                    "text_match": text_match,
                    "sender_match": sender_match,
                },
                timeout=120.0,
            )
            if handled:
                return dict(proxied or {})

        return self._run_web_space_action(
            profile,
            space_id,
            lambda page, _sid, _sname: list_reactions_on_page(
                page,
                message_id=message_id,
                text_match=text_match,
                sender_match=sender_match,
            ),
            status_text=f"Reading reactions in {space_id}…",
            allow_fresh_tab_retry=True,
        )

    def _web_add_reaction(
        self,
        profile: AccountProfile,
        space_id: str,
        *,
        emoji: str,
        message_id: str = "",
        text_match: str = "",
        sender_match: str = "",
    ) -> dict[str, Any]:
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_add_reaction_once(
                prof,
                space_id,
                emoji=emoji,
                message_id=message_id,
                text_match=text_match,
                sender_match=sender_match,
            ),
        )

    def _web_add_reaction_once(
        self,
        profile: AccountProfile,
        space_id: str,
        *,
        emoji: str,
        message_id: str = "",
        text_match: str = "",
        sender_match: str = "",
    ) -> dict[str, Any]:
        if self._is_live_web_profile(profile):
            handled, proxied = self._try_daemon_bridge_execute(
                "add_reaction_raw",
                {
                    "account": profile.alias,
                    "space_id": space_id,
                    "emoji": emoji,
                    "message_id": message_id,
                    "text_match": text_match,
                    "sender_match": sender_match,
                },
                timeout=120.0,
            )
            if handled:
                return dict(proxied or {})

        return self._run_web_space_action(
            profile,
            space_id,
            lambda page, _sid, _sname: add_reaction_on_page(
                page,
                emoji,
                message_id=message_id,
                text_match=text_match,
                sender_match=sender_match,
            ),
            status_text=f"Adding {emoji} reaction in {space_id}…",
        )

    def _web_delete_reaction(
        self,
        profile: AccountProfile,
        space_id: str,
        *,
        emoji: str,
        message_id: str = "",
        text_match: str = "",
        sender_match: str = "",
    ) -> dict[str, Any]:
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_delete_reaction_once(
                prof,
                space_id,
                emoji=emoji,
                message_id=message_id,
                text_match=text_match,
                sender_match=sender_match,
            ),
        )

    def _web_delete_reaction_once(
        self,
        profile: AccountProfile,
        space_id: str,
        *,
        emoji: str,
        message_id: str = "",
        text_match: str = "",
        sender_match: str = "",
    ) -> dict[str, Any]:
        if self._is_live_web_profile(profile):
            handled, proxied = self._try_daemon_bridge_execute(
                "delete_reaction_raw",
                {
                    "account": profile.alias,
                    "space_id": space_id,
                    "emoji": emoji,
                    "message_id": message_id,
                    "text_match": text_match,
                    "sender_match": sender_match,
                },
                timeout=120.0,
            )
            if handled:
                return dict(proxied or {})

        return self._run_web_space_action(
            profile,
            space_id,
            lambda page, _sid, _sname: delete_reaction_on_page(
                page,
                emoji,
                message_id=message_id,
                text_match=text_match,
                sender_match=sender_match,
            ),
            status_text=f"Removing {emoji} reaction in {space_id}…",
        )
