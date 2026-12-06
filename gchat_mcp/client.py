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
import mimetypes
import re
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, TypeVar

import httpx

from .auth import (
    CHAT_WEB_ORIGIN,
    SAPISID_COOKIE_NAMES,
    AccountProfile,
    AccountStore,
    detect_system_browser_channel,
    get_valid_bearer_token,
    mask_webhook_url,
    refresh_web_session,
)
from .policy import PrivacyPolicy
from .vault import ChatVault, now_iso, parse_rfc3339_to_ms

CHAT_API_BASE = "https://chat.googleapis.com/v1"
CHAT_UPLOAD_BASE = "https://chat.googleapis.com/upload/v1"

_T = TypeVar("_T")


class WebSessionExpiredError(PermissionError):
    """Raised when a Google Chat web-mode browser session is signed out or missing SAPISID cookies."""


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
    ) -> None:
        self.store = store
        self.policy = policy
        self.vault = vault
        self._http_client_factory = http_client_factory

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
        max_messages: int = 500,
        download_media: bool = True,
        detect_remote_deletions: bool = True,
    ) -> dict[str, Any]:
        """Incrementally sync a Google Chat space into the SHA-256 SQLite FTS5 vault."""
        profile = self.store.get_account(account)
        space_id = self._resolve_space_id(profile, space)
        sp_meta = self.vault.resolve_space(space_id, account=profile.alias)
        self.policy.ensure_space_allowed(sp_meta or space_id, account=profile.alias)

        raw_msgs = self.fetch_messages_live(space_id, account=profile.alias, max_messages=max_messages)
        added = 0
        edited = 0
        omitted = 0
        media_saved = 0
        live_ids: set[str] = set()
        min_ts: int | None = None

        for m in raw_msgs:
            if self.policy.is_message_ignored(m):
                omitted += 1
                continue
            live_ids.add(m["message_id"])
            if m["create_time_ms"]:
                min_ts = m["create_time_ms"] if min_ts is None else min(min_ts, m["create_time_ms"])

            if download_media and profile.mode != "web":
                red_check, rcount = self.policy.redact_message(m)
                if not (rcount > 0 and self.policy.block_media_on_redacted):
                    for att in m.get("attachments") or []:
                        rname = att.get("resource_name")
                        if not rname:
                            continue
                        existing = self.vault.get_attachment_record(
                            m["message_id"], int(att.get("index", 0)), account=profile.alias
                        )
                        if existing and Path(existing["local_path"]).exists():
                            att["local_path"] = existing["local_path"]
                            att["sha256"] = existing["sha256"]
                            continue
                        try:
                            blob = self.download_media_bytes(rname, account=profile.alias)
                            rec = self.vault.record_attachment_file(
                                account=profile.alias,
                                space_id=m["space_id"],
                                message_id=m["message_id"],
                                attachment_index=int(att.get("index", 0)),
                                resource_name=rname,
                                file_name=att.get("content_name") or att.get("name") or "attachment.bin",
                                content_type=att.get("content_type") or "application/octet-stream",
                                data=blob,
                            )
                            att["local_path"] = rec["local_path"]
                            att["sha256"] = rec["sha256"]
                            att["size_bytes"] = rec["size_bytes"]
                            media_saved += 1
                        except Exception:
                            pass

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

        # Refresh space read state in OAuth / env Bearer token mode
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
                        },
                        account_email=profile.email,
                    )
            except Exception:
                pass

        return {
            "account": profile.alias,
            "space_id": space_id,
            "fetched": len(raw_msgs),
            "added": added,
            "edited": edited,
            "ignored_omitted": omitted,
            "media_saved": media_saved,
            "deleted_remotely_preserved": len(deleted_preserved),
            "synced_at": now_iso(),
        }

    def sync_all_spaces(
        self,
        *,
        account: str | None = None,
        all_accounts: bool = False,
        max_messages_per_space: int = 250,
        download_media: bool = True,
        progress_cb: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        profiles = self.store.list_accounts() if all_accounts else [self.store.get_account(account)]
        results: list[dict[str, Any]] = []
        for prof in profiles:
            if self.policy.is_account_ignored(prof.alias, prof.email):
                continue
            if progress_cb:
                try:
                    progress_cb(f"Syncing {prof.alias} ({prof.email or prof.mode})…")
                except Exception:
                    pass
            if prof.mode == "web":
                try:
                    web_results = self._web_sync_account(
                        prof,
                        max_messages_per_space=max_messages_per_space,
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
                            max_messages=max_messages_per_space,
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
        dry_run: bool = True,
    ) -> dict[str, Any]:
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

        payload: dict[str, Any] = {}
        if text:
            payload["text"] = text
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
            return self._web_send_message(profile, space_id, text)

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

    def list_reactions(self, message_id: str, *, account: str | None = None) -> dict[str, Any]:
        profile = self.store.get_account(account)
        if profile.mode == "web":
            raise NotImplementedError("Listing reactions requires `oauth` or `service_account` mode.")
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

    def add_reaction(
        self,
        message_id: str,
        emoji: str,
        *,
        account: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        space_id = message_id.split("/messages/", 1)[0] if "/messages/" in message_id else ""
        self.policy.ensure_send_allowed(account=profile.alias, space=space_id or None)
        if dry_run:
            return {"dry_run": True, "account": profile.alias, "message_id": message_id, "emoji": emoji}
        if profile.mode == "web":
            raise NotImplementedError("Adding reactions via REST requires `oauth` or `service_account` mode.")
        raw = self._rest_request(
            profile,
            "POST",
            f"{message_id}/reactions",
            json_body={"emoji": {"unicode": emoji}},
        )
        return {"dry_run": False, "status": "reacted", "reaction": raw}

    def delete_reaction(
        self,
        reaction_id: str,
        *,
        account: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        profile = self.store.get_account(account)
        if dry_run:
            return {"dry_run": True, "account": profile.alias, "reaction_id": reaction_id}
        if profile.mode == "web":
            raise NotImplementedError("Deleting reactions requires `oauth` or `service_account` mode.")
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
        if profile.mode in ("oauth", "service_account", "env"):
            listed = self.list_spaces(account=profile.alias, fetch_all=True)
            low = s.lower()
            for sp in listed["spaces"]:
                if low == sp["display_name"].lower() or low in sp["display_name"].lower():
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
        items = page.evaluate(
            r"""() => {
                const out = [];
                const seen = new Set();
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
                    const rawLines = (el.getAttribute('aria-label') || el.innerText || '')
                        .split('\n')
                        .map(s => s.trim())
                        .filter(Boolean);
                    const name = (rawLines[0] || '').replace(/\s+/g, ' ').trim();
                    if (id && name && !seen.has(id)) {
                        seen.add(id);
                        out.push({
                            space_id: id,
                            web_group_id: webGroup,
                            display_name: name,
                            space_type: kind === 'dm' ? 'DIRECT_MESSAGE' : 'SPACE',
                        });
                    }
                });
                return out;
            }"""
        )
        return items if isinstance(items, list) else []

    @staticmethod
    def _extract_web_messages(
        page: Any,
        profile: AccountProfile,
        space_id: str,
        space_name: str,
        *,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        raw_items = page.evaluate(
            r"""(maxCount) => {
                const candidates = Array.from(
                    document.querySelectorAll('c-wiz[data-topic-id], [data-message-id], [data-created-timestamp]')
                ).filter(el => !el.closest('[data-group-id]'));
                const nodes = candidates.length
                    ? candidates
                    : Array.from(document.querySelectorAll('[role="listitem"]')).filter(
                        el => !el.hasAttribute('data-group-id') && !el.closest('[data-group-id]') && !el.closest('[role="navigation"]')
                    );
                const out = [];
                const seen = new Set();
                for (const el of nodes.slice(-Math.max(1, maxCount))) {
                    const mid = (el.getAttribute('data-message-id') || el.getAttribute('data-id') || '').trim();
                    const topicId = (el.getAttribute('data-topic-id') || '').trim();
                    const creatorAttr = (
                        el.getAttribute('data-creator-name')
                        || el.getAttribute('data-name')
                        || (el.querySelector('[data-creator-name], [data-name]')?.getAttribute('data-creator-name'))
                        || (el.querySelector('[data-creator-name], [data-name]')?.getAttribute('data-name'))
                        || ''
                    ).trim();
                    const tsAttr = (
                        el.getAttribute('data-created-timestamp')
                        || el.getAttribute('data-absolute-timestamp')
                        || (el.querySelector('[data-absolute-timestamp]')?.getAttribute('data-absolute-timestamp'))
                        || (el.querySelector('[data-created-timestamp]')?.getAttribute('data-created-timestamp'))
                        || ''
                    ).trim();
                    const rawText = (el.innerText || '').trim();
                    if (!rawText) continue;
                    const lines = rawText.split('\n').map(s => s.trim()).filter(Boolean);
                    if (!lines.length) continue;
                    let sender = creatorAttr || lines[0] || 'Unknown';
                    let bodyLines = creatorAttr ? lines.filter((ln, idx) => !(idx === 0 && ln === creatorAttr)) : lines.slice(1);
                    const body = (bodyLines.join('\n') || rawText).trim();
                    const dedupKey = mid || (sender + '|' + tsAttr + '|' + body.slice(0, 120));
                    if (seen.has(dedupKey)) continue;
                    seen.add(dedupKey);
                    out.push({
                        message_id: mid,
                        thread_id: topicId,
                        sender_name: sender,
                        text: body,
                        create_time: tsAttr,
                    });
                }
                return out;
            }""",
            int(limit),
        )
        messages: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_items or []):
            text = str(item.get("text") or "").strip()
            if not text:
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
                digest = hashlib.sha256(
                    f"{space_id}|{sender_name}|{raw_ts}|{text}".encode("utf-8", errors="ignore")
                ).hexdigest()[:20]
                mid = f"{space_id}/messages/web_{digest}"

            thread_id = str(item.get("thread_id") or "").strip()
            if thread_id and not thread_id.startswith("spaces/"):
                thread_id = f"{space_id}/threads/{thread_id}"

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
                    "reactions": [],
                    "attachments": [],
                    "cards": [],
                }
            )
        return messages

    def _navigate_web_space(
        self,
        page: Any,
        profile: AccountProfile,
        space_id: str,
        *,
        web_group_id: str = "",
        space_type: str = "",
    ) -> None:
        slug = space_id.replace("spaces/", "")
        group_candidates = [g for g in (web_group_id, f"space/{slug}", f"dm/{slug}", f"room/{slug}") if g]
        for gid in group_candidates:
            try:
                loc = page.locator(f'[data-group-id="{gid}"]').first
                if loc.count() > 0 and loc.is_visible():
                    loc.click(timeout=5_000)
                    page.wait_for_timeout(2500)
                    return
            except Exception:
                continue
        route = "dm" if (space_type == "DIRECT_MESSAGE" or web_group_id.startswith("dm/")) else "chat"
        page.goto(
            f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/app/{route}/{slug}",
            wait_until="domcontentloaded",
            timeout=35_000,
        )
        page.wait_for_timeout(4500)

    def _web_sync_account(
        self,
        profile: AccountProfile,
        *,
        max_spaces: int = 30,
        max_messages_per_space: int = 100,
        progress_cb: Callable[[str], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Sync spaces and messages for a `mode='web'` account inside ONE headless browser session."""
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_sync_account_once(
                prof,
                max_spaces=max_spaces,
                max_messages_per_space=max_messages_per_space,
                progress_cb=progress_cb,
            ),
        )

    def _web_sync_account_once(
        self,
        profile: AccountProfile,
        *,
        max_spaces: int = 30,
        max_messages_per_space: int = 100,
        progress_cb: Callable[[str], None] | None = None,
    ) -> list[dict[str, Any]]:
        from playwright.sync_api import sync_playwright

        url = f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/"
        results: list[dict[str, Any]] = []
        with sync_playwright() as p:
            context = self._open_web_context(p, profile, headless=True)
            try:
                page = context.pages[0] if context.pages else context.new_page()
                page.goto(url, wait_until="domcontentloaded", timeout=35_000)
                page.wait_for_timeout(5500)
                self._ensure_web_session_authenticated(context, page, profile)
                spaces = self._extract_web_spaces(page)[: max(1, int(max_spaces))]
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
                        for m in msgs:
                            if self.policy.is_message_ignored(m):
                                omitted += 1
                                continue
                            res = self.vault.upsert_message(profile.alias, m, account_email=profile.email)
                            if res["status"] == "added":
                                added += 1
                            elif res["status"] == "edited":
                                edited += 1
                        results.append(
                            {
                                "account": profile.alias,
                                "space_id": sp["space_id"],
                                "display_name": self.policy.redact_text(sp["display_name"]),
                                "fetched": len(msgs),
                                "added": added,
                                "edited": edited,
                                "ignored_omitted": omitted,
                                "synced_at": now_iso(),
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
            finally:
                context.close()
        return results

    def _ensure_web_session_authenticated(self, context: Any, page: Any, profile: AccountProfile) -> None:
        """Detect expired/signed-out Google Chat web sessions (accounts.google.com redirect or missing SAPISID)."""
        cur_url = str(getattr(page, "url", "") or "")
        cookies = context.cookies(["https://chat.google.com", "https://mail.google.com", "https://google.com"])
        cmap = {c.get("name"): c.get("value") for c in (cookies or []) if isinstance(c, dict) and c.get("name")}
        if "accounts.google.com" in cur_url or not any(k in cmap for k in SAPISID_COOKIE_NAMES):
            raise WebSessionExpiredError(
                f"Google Chat web session for account {profile.alias!r} appears expired or signed out. "
                f"Reconnect interactively via https://roshi.chat.local/setup?reason=reauth&account={profile.alias} or "
                f"`connect_account(alias={profile.alias!r}, mode='web', headless=False)`."
            )

    def _run_with_web_session_retry(
        self,
        profile: AccountProfile,
        operation: Callable[[AccountProfile], _T],
    ) -> _T:
        """Run a web-mode Playwright operation; if cookies expired, retry once via silent headless refresh."""
        try:
            return operation(profile)
        except WebSessionExpiredError:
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
        from playwright.sync_api import sync_playwright

        url = f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/"
        spaces: list[dict[str, Any]] = []
        with sync_playwright() as p:
            context = self._open_web_context(p, profile, headless=True)
            try:
                page = context.pages[0] if context.pages else context.new_page()
                page.goto(url, wait_until="domcontentloaded", timeout=35_000)
                page.wait_for_timeout(5500)
                self._ensure_web_session_authenticated(context, page, profile)
                spaces = self._extract_web_spaces(page)
                self._persist_context_cookies(context, profile)
            finally:
                context.close()
        return spaces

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
        from playwright.sync_api import sync_playwright

        sp_meta = self.vault.resolve_space(space_id, account=profile.alias)
        raw_meta: dict[str, Any] = {}
        if sp_meta and isinstance(sp_meta.get("raw_json"), str):
            try:
                raw_meta = __import__("json").loads(sp_meta["raw_json"])
            except Exception:
                raw_meta = {}
        web_gid = str(raw_meta.get("web_group_id") or "")
        sp_type = str((sp_meta or {}).get("space_type") or "")

        messages: list[dict[str, Any]] = []
        with sync_playwright() as p:
            context = self._open_web_context(p, profile, headless=True)
            try:
                page = context.pages[0] if context.pages else context.new_page()
                page.goto(f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/", wait_until="domcontentloaded", timeout=35_000)
                page.wait_for_timeout(5000)
                self._ensure_web_session_authenticated(context, page, profile)
                self._navigate_web_space(
                    page,
                    profile,
                    space_id,
                    web_group_id=web_gid,
                    space_type=sp_type,
                )
                messages = self._extract_web_messages(page, profile, space_id, space_name, limit=limit)
                self._persist_context_cookies(context, profile)
            finally:
                context.close()
        return messages

    def _web_send_message(self, profile: AccountProfile, space_id: str, text: str) -> dict[str, Any]:
        return self._run_with_web_session_retry(
            profile,
            lambda prof: self._web_send_message_once(prof, space_id, text),
        )

    def _web_send_message_once(self, profile: AccountProfile, space_id: str, text: str) -> dict[str, Any]:
        from playwright.sync_api import sync_playwright

        sp_meta = self.vault.resolve_space(space_id, account=profile.alias)
        raw_meta: dict[str, Any] = {}
        if sp_meta and isinstance(sp_meta.get("raw_json"), str):
            try:
                raw_meta = __import__("json").loads(sp_meta["raw_json"])
            except Exception:
                raw_meta = {}
        web_gid = str(raw_meta.get("web_group_id") or "")
        sp_type = str((sp_meta or {}).get("space_type") or "")
        space_name = str((sp_meta or {}).get("display_name") or space_id)

        with sync_playwright() as p:
            context = self._open_web_context(p, profile, headless=True)
            try:
                page = context.pages[0] if context.pages else context.new_page()
                page.goto(f"{CHAT_WEB_ORIGIN}/u/{int(profile.authuser)}/", wait_until="domcontentloaded", timeout=35_000)
                page.wait_for_timeout(5000)
                self._ensure_web_session_authenticated(context, page, profile)
                self._navigate_web_space(
                    page,
                    profile,
                    space_id,
                    web_group_id=web_gid,
                    space_type=sp_type,
                )
                box = page.locator('div[role="textbox"][contenteditable="true"]').last
                box.wait_for(state="visible", timeout=20_000)
                box.click()
                box.fill(text)
                page.keyboard.press("Enter")
                page.wait_for_timeout(1500)
                self._persist_context_cookies(context, profile)
            finally:
                context.close()

        ts_ms = int(time.time() * 1000)
        sent_msg = {
            "account": profile.alias,
            "account_email": profile.email,
            "space_id": space_id,
            "space_name": space_name,
            "message_id": f"{space_id}/messages/web_sent_{ts_ms}",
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
            "mentions": [],
            "reactions": [],
            "attachments": [],
            "cards": [],
        }
        self.vault.upsert_message(profile.alias, sent_msg, account_email=profile.email)
        return {
            "dry_run": False,
            "status": "sent_via_web",
            "account": profile.alias,
            "space_id": space_id,
            "message": self.policy.redact_message(sent_msg)[0],
        }
