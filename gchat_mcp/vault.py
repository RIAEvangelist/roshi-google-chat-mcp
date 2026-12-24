"""Local SHA-256 SQLite FTS5 vault for Roshi's Google Chat MCP.

Stores synced and imported Google Chat spaces, members, threads, messages, reactions,
and SHA-256 hashed attachments in `~/RoshiGoogleChat/vault.db` (override via
`ROSHI_GCHAT_VAULT_DIR`).

Integrity guarantees:
- Non-destructive edit tracking: preserves `original_text` and appends prior versions
  to `edit_history` whenever a remote message is edited.
- Non-destructive deletion shield: never deletes vaulted messages when they vanish
  remotely — stamps `deleted_remotely_at` for chain-of-custody and alerting.
- Anti-oracle privacy enforcement: every search query is re-verified post-redaction
  so searching for a redacted secret cannot reveal its presence.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .policy import PrivacyPolicy

DEFAULT_VAULT_DIR = Path(
    os.environ.get("ROSHI_GCHAT_VAULT_DIR") or (Path.home() / "RoshiGoogleChat")
)

_RELATIVE_RX = re.compile(r"^(\d+(?:\.\d+)?)\s*([smhdw])$", re.IGNORECASE)
_DATE_ONLY_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")

GENERIC_WEB_SPACE_LABELS = frozenset(
    {
        "go back",
        "back",
        "back to chat",
        "go back to chat",
        "go back to home",
        "active",
        "active now",
        "away",
        "do not disturb",
        "dnd",
        "offline",
        "busy",
        "in a meeting",
        "status: active",
        "status: away",
        "status: do not disturb",
        "status: offline",
        "status: busy",
        "unread",
        "chat",
        "google chat",
        "home",
        "mentions",
        "starred",
        "direct messages",
        "spaces",
        "pinned",
        "search",
        "menu",
        "close",
        "more options",
        "new chat",
        "start a chat",
        "loading",
        "loading...",
        "toggle unread filter",
        "history is on",
        "history is off",
    }
)


def is_excluded_space_display_name(value: str | None) -> bool:
    """Return True when a space display label is empty or UI header/nav/presence chrome."""
    norm = re.sub(r"\s+", " ", str(value or "").strip()).lower()
    return (not norm) or (norm in GENERIC_WEB_SPACE_LABELS)


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def format_timestamp_ms(ts_ms: int | None) -> str:
    if not ts_ms:
        return ""
    return (
        dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=dt.timezone.utc)
        .astimezone()
        .isoformat(timespec="seconds")
    )


def parse_rfc3339_to_ms(value: str | int | float | None) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)):
        v = int(value)
        return v if v > 10_000_000_000 else v * 1000
    s = str(value).strip()
    if not s:
        return 0
    if s.isdigit():
        v = int(s)
        return v if v > 10_000_000_000 else v * 1000
    # Handle Google Takeout timestamps like "Friday, June 5, 2026 at 3:14:00 PM UTC"
    for fmt in (
        "%A, %B %d, %Y at %I:%M:%S %p %Z",
        "%B %d, %Y at %I:%M:%S %p %Z",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            parsed = dt.datetime.strptime(s.replace("UTC", "GMT"), fmt.replace("%Z", "GMT"))
            return int(parsed.replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
        except ValueError:
            continue
    try:
        iso = s.replace("Z", "+00:00")
        # Truncate nanoseconds to microseconds for Python <3.11 edge cases
        iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)
        parsed = dt.datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            parsed = parsed.astimezone()
        return int(parsed.timestamp() * 1000)
    except ValueError:
        return 0


def parse_timestamp_filter(value: str | int | None, *, end_of_day: bool = False) -> int | None:
    """Parse ISO date/datetime, relative offset ('7d', '24h'), or epoch ms into epoch ms.

    Date-only strings (`YYYY-MM-DD`) resolve to `00:00:00.000` local time by default,
    or `23:59:59.999` local time when `end_of_day=True` (inclusive `until` range).
    """
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        v = int(value)
        return v if v > 10_000_000_000 else v * 1000
    s = str(value).strip()
    if not s:
        return None
    if s.isdigit():
        v = int(s)
        return v if v > 10_000_000_000 else v * 1000

    m = _RELATIVE_RX.match(s)
    if m:
        amt = float(m.group(1))
        unit = m.group(2).lower()
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
        delta_ms = int(amt * mult * 1000)
        return int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000) - delta_ms

    if _DATE_ONLY_RX.match(s):
        y, mo, d = (int(p) for p in s.split("-"))
        local_tz = dt.datetime.now().astimezone().tzinfo
        if end_of_day:
            t = dt.datetime(y, mo, d, 23, 59, 59, 999000, tzinfo=local_tz)
        else:
            t = dt.datetime(y, mo, d, 0, 0, 0, 0, tzinfo=local_tz)
        return int(t.timestamp() * 1000)

    ms = parse_rfc3339_to_ms(s)
    if ms <= 0:
        raise ValueError(f"Unrecognized date/time filter: {value!r}")
    return ms


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class ChatVault:
    """SQLite + FTS5 local vault for synced/imported Google Chat spaces and attachments."""

    def __init__(
        self,
        vault_dir: Path | str | None = None,
        policy: PrivacyPolicy | None = None,
    ) -> None:
        env_dir = os.environ.get("ROSHI_GCHAT_VAULT_DIR")
        self.vault_dir = (
            Path(vault_dir) if vault_dir else (Path(env_dir) if env_dir else DEFAULT_VAULT_DIR)
        )
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.vault_dir / "vault.db"
        self.media_root = self.vault_dir / "media"
        self.media_root.mkdir(parents=True, exist_ok=True)
        self.policy = policy or PrivacyPolicy()
        self._init_db()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS spaces (
                    space_key TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    account_email TEXT DEFAULT '',
                    space_id TEXT NOT NULL,
                    display_name TEXT DEFAULT '',
                    space_type TEXT DEFAULT 'SPACE',
                    single_user_bot_dm INTEGER DEFAULT 0,
                    threaded INTEGER DEFAULT 1,
                    external_user_allowed INTEGER DEFAULT 0,
                    member_count INTEGER DEFAULT 0,
                    last_read_ms INTEGER DEFAULT 0,
                    last_message_ms INTEGER DEFAULT 0,
                    last_synced_at TEXT DEFAULT '',
                    raw_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS members (
                    member_key TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    space_id TEXT NOT NULL,
                    member_id TEXT NOT NULL,
                    display_name TEXT DEFAULT '',
                    email TEXT DEFAULT '',
                    role TEXT DEFAULT '',
                    member_type TEXT DEFAULT 'HUMAN',
                    raw_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS messages (
                    message_key TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    account_email TEXT DEFAULT '',
                    space_id TEXT NOT NULL,
                    space_name TEXT DEFAULT '',
                    message_id TEXT NOT NULL,
                    thread_id TEXT DEFAULT '',
                    sender_id TEXT DEFAULT '',
                    sender_name TEXT DEFAULT '',
                    sender_email TEXT DEFAULT '',
                    sender_type TEXT DEFAULT 'HUMAN',
                    is_outgoing INTEGER DEFAULT 0,
                    create_time TEXT DEFAULT '',
                    create_time_ms INTEGER DEFAULT 0,
                    last_update_time TEXT DEFAULT '',
                    text TEXT DEFAULT '',
                    formatted_text TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history_json TEXT DEFAULT '[]',
                    deleted_remotely_at TEXT DEFAULT '',
                    mentions_json TEXT DEFAULT '[]',
                    reactions_json TEXT DEFAULT '[]',
                    attachments_json TEXT DEFAULT '[]',
                    cards_json TEXT DEFAULT '[]',
                    raw_json TEXT DEFAULT '{}',
                    synced_at TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_messages_space_ts
                    ON messages(account, space_id, create_time_ms);
                CREATE INDEX IF NOT EXISTS idx_messages_thread
                    ON messages(account, space_id, thread_id, create_time_ms);
                CREATE INDEX IF NOT EXISTS idx_messages_ts
                    ON messages(create_time_ms);

                CREATE TABLE IF NOT EXISTS attachments (
                    attachment_key TEXT PRIMARY KEY,
                    account TEXT NOT NULL,
                    space_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    attachment_index INTEGER DEFAULT 0,
                    resource_name TEXT DEFAULT '',
                    file_name TEXT DEFAULT '',
                    content_type TEXT DEFAULT '',
                    local_path TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    size_bytes INTEGER DEFAULT 0,
                    downloaded_at TEXT DEFAULT ''
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
                    message_key UNINDEXED,
                    space_name,
                    sender_name,
                    text,
                    attachment_names
                );
                """
            )

    # ------------------------------------------------------------------
    # Upserts & Chain-of-Custody Preservation
    # ------------------------------------------------------------------

    def upsert_space(self, account: str, space: dict[str, Any], *, account_email: str = "") -> None:
        space_id = str(space.get("space_id") or space.get("name") or "")
        if not space_id:
            return
        space_key = f"{account}::{space_id}"
        raw_display = str(
            space.get("display_name") or space.get("displayName") or ""
        ).strip()
        space_type = str(space.get("space_type") or space.get("spaceType") or space.get("type") or "SPACE")
        with self._connect() as conn:
            existing_row = conn.execute(
                "SELECT display_name FROM spaces WHERE space_key = ?",
                (space_key,),
            ).fetchone()
            existing_name = str(existing_row["display_name"] or "").strip() if existing_row else ""
            if raw_display and raw_display != space_id and not is_excluded_space_display_name(raw_display):
                display_name = raw_display
            elif existing_name and not is_excluded_space_display_name(existing_name):
                display_name = existing_name
            else:
                display_name = space_id
            stored_space = dict(space)
            stored_space["display_name"] = display_name
            if "displayName" in stored_space and is_excluded_space_display_name(
                str(stored_space.get("displayName") or "")
            ):
                stored_space["displayName"] = display_name
            conn.execute(
                """
                INSERT INTO spaces (
                    space_key, account, account_email, space_id, display_name, space_type,
                    single_user_bot_dm, threaded, external_user_allowed, member_count,
                    last_read_ms, last_message_ms, last_synced_at, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(space_key) DO UPDATE SET
                    account_email = CASE WHEN excluded.account_email != '' THEN excluded.account_email ELSE spaces.account_email END,
                    display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE spaces.display_name END,
                    space_type = excluded.space_type,
                    single_user_bot_dm = excluded.single_user_bot_dm,
                    threaded = excluded.threaded,
                    external_user_allowed = excluded.external_user_allowed,
                    member_count = CASE WHEN excluded.member_count > 0 THEN excluded.member_count ELSE spaces.member_count END,
                    last_read_ms = MAX(spaces.last_read_ms, excluded.last_read_ms),
                    last_message_ms = MAX(spaces.last_message_ms, excluded.last_message_ms),
                    last_synced_at = excluded.last_synced_at,
                    raw_json = excluded.raw_json
                """,
                (
                    space_key,
                    account,
                    account_email or str(space.get("account_email", "")),
                    space_id,
                    display_name,
                    space_type,
                    1 if space.get("single_user_bot_dm") else 0,
                    1 if space.get("threaded", True) else 0,
                    1 if space.get("external_user_allowed") else 0,
                    int(space.get("member_count") or 0),
                    int(space.get("last_read_ms") or 0),
                    int(space.get("last_message_ms") or 0),
                    now_iso(),
                    json.dumps(stored_space, ensure_ascii=False),
                ),
            )

    def touch_space_synced(
        self,
        account: str,
        space_id: str,
        *,
        account_email: str = "",
        display_name: str = "",
        last_message_ms: int = 0,
        synced_at: str | None = None,
    ) -> str:
        """Advance `spaces.last_synced_at` (and `last_message_ms`) after any space sync, creating the row if needed."""
        ts = synced_at or now_iso()
        space_key = f"{account}::{space_id}"
        clean_display = (
            display_name.strip()
            if display_name and not is_excluded_space_display_name(display_name)
            else space_id
        )
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE spaces
                SET last_synced_at = ?,
                    last_message_ms = MAX(last_message_ms, ?)
                WHERE space_key = ?
                """,
                (ts, int(last_message_ms or 0), space_key),
            )
            if cur.rowcount == 0:
                conn.execute(
                    """
                    INSERT INTO spaces (
                        space_key, account, account_email, space_id, display_name, space_type,
                        last_message_ms, last_synced_at, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        space_key,
                        account,
                        account_email,
                        space_id,
                        clean_display,
                        "SPACE",
                        int(last_message_ms or 0),
                        ts,
                        json.dumps({"space_id": space_id, "display_name": clean_display}, ensure_ascii=False),
                    ),
                )
        return ts

    def space_sync_age_seconds(self, sp: dict[str, Any] | None, *, now_ts: float | None = None) -> float | None:
        """Return age in seconds since `sp['last_synced_at']`, or None if missing/unparseable."""
        if not sp:
            return None
        raw_ts = str(sp.get("last_synced_at") or "").strip()
        if not raw_ts:
            return None
        ms = parse_rfc3339_to_ms(raw_ts)
        if ms <= 0:
            return None
        now_s = time.time() if now_ts is None else float(now_ts)
        return max(0.0, round(now_s - (ms / 1000.0), 1))

    def upsert_members(self, account: str, space_id: str, members: list[dict[str, Any]]) -> None:
        if not members:
            return
        with self._connect() as conn:
            for m in members:
                mid = str(m.get("member_id") or m.get("name") or m.get("email") or "")
                if not mid:
                    continue
                mkey = f"{account}::{space_id}::{mid}"
                conn.execute(
                    """
                    INSERT INTO members (
                        member_key, account, space_id, member_id, display_name, email, role, member_type, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(member_key) DO UPDATE SET
                        display_name = excluded.display_name,
                        email = excluded.email,
                        role = excluded.role,
                        member_type = excluded.member_type,
                        raw_json = excluded.raw_json
                    """,
                    (
                        mkey,
                        account,
                        space_id,
                        mid,
                        str(m.get("display_name") or ""),
                        str(m.get("email") or ""),
                        str(m.get("role") or ""),
                        str(m.get("member_type") or "HUMAN"),
                        json.dumps(m, ensure_ascii=False),
                    ),
                )
            conn.execute(
                "UPDATE spaces SET member_count = ? WHERE space_key = ?",
                (len(members), f"{account}::{space_id}"),
            )

    def upsert_message(
        self,
        account: str,
        msg: dict[str, Any],
        *,
        account_email: str = "",
    ) -> dict[str, Any]:
        """Upsert a message while preserving original_text & edit_history if modified remotely.

        Returns `{"status": "added" | "edited" | "unchanged", "message_key": ...}`.
        """
        space_id = str(msg.get("space_id") or "")
        message_id = str(msg.get("message_id") or "")
        if not space_id or not message_id:
            return {"status": "skipped", "message_key": ""}

        mkey = f"{account}::{message_id}"
        text = str(msg.get("text") or "")
        formatted_text = str(msg.get("formatted_text") or text)
        ts_ms = int(msg.get("create_time_ms") or parse_rfc3339_to_ms(msg.get("create_time")))
        create_time = str(msg.get("create_time") or format_timestamp_ms(ts_ms))
        last_update_time = str(msg.get("last_update_time") or "")
        space_name = str(msg.get("space_name") or space_id)
        attachments = msg.get("attachments") or []
        reactions = msg.get("reactions") or []
        mentions = msg.get("mentions") or []
        cards = msg.get("cards") or []
        att_names = " ".join(
            f"{a.get('name', '')} {a.get('content_name', '')} {a.get('caption', '')}"
            for a in attachments
            if isinstance(a, dict)
        ).strip()

        status = "added"
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT text, original_text, edit_history_json, reactions_json, deleted_remotely_at FROM messages WHERE message_key = ?",
                (mkey,),
            ).fetchone()

            original_text = text
            edit_history: list[dict[str, Any]] = []
            deleted_remotely_at = ""

            if existing is not None:
                prev_text = str(existing["text"] or "")
                original_text = str(existing["original_text"] or prev_text)
                deleted_remotely_at = str(existing["deleted_remotely_at"] or "")
                try:
                    edit_history = json.loads(existing["edit_history_json"] or "[]")
                except Exception:
                    edit_history = []
                if prev_text != text:
                    status = "edited"
                    edit_history.append(
                        {
                            "text": prev_text,
                            "captured_at": now_iso(),
                        }
                    )
                else:
                    status = "unchanged"

            conn.execute(
                """
                INSERT INTO messages (
                    message_key, account, account_email, space_id, space_name, message_id,
                    thread_id, sender_id, sender_name, sender_email, sender_type, is_outgoing,
                    create_time, create_time_ms, last_update_time, text, formatted_text,
                    original_text, edit_history_json, deleted_remotely_at,
                    mentions_json, reactions_json, attachments_json, cards_json, raw_json, synced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(message_key) DO UPDATE SET
                    space_name = CASE WHEN excluded.space_name != '' THEN excluded.space_name ELSE messages.space_name END,
                    thread_id = CASE WHEN excluded.thread_id != '' THEN excluded.thread_id ELSE messages.thread_id END,
                    sender_name = CASE WHEN excluded.sender_name != '' THEN excluded.sender_name ELSE messages.sender_name END,
                    sender_email = CASE WHEN excluded.sender_email != '' THEN excluded.sender_email ELSE messages.sender_email END,
                    is_outgoing = excluded.is_outgoing,
                    last_update_time = excluded.last_update_time,
                    text = excluded.text,
                    formatted_text = excluded.formatted_text,
                    original_text = excluded.original_text,
                    edit_history_json = excluded.edit_history_json,
                    mentions_json = excluded.mentions_json,
                    reactions_json = excluded.reactions_json,
                    attachments_json = excluded.attachments_json,
                    cards_json = excluded.cards_json,
                    raw_json = excluded.raw_json,
                    synced_at = excluded.synced_at
                """,
                (
                    mkey,
                    account,
                    account_email or str(msg.get("account_email", "")),
                    space_id,
                    space_name,
                    message_id,
                    str(msg.get("thread_id") or ""),
                    str(msg.get("sender_id") or ""),
                    str(msg.get("sender_name") or ""),
                    str(msg.get("sender_email") or ""),
                    str(msg.get("sender_type") or "HUMAN"),
                    1 if msg.get("is_outgoing") else 0,
                    create_time,
                    ts_ms,
                    last_update_time,
                    text,
                    formatted_text,
                    original_text,
                    json.dumps(edit_history, ensure_ascii=False),
                    deleted_remotely_at,
                    json.dumps(mentions, ensure_ascii=False),
                    json.dumps(reactions, ensure_ascii=False),
                    json.dumps(attachments, ensure_ascii=False),
                    json.dumps(cards, ensure_ascii=False),
                    json.dumps(msg, ensure_ascii=False),
                    now_iso(),
                ),
            )

            conn.execute("DELETE FROM messages_fts WHERE message_key = ?", (mkey,))
            conn.execute(
                "INSERT INTO messages_fts (message_key, space_name, sender_name, text, attachment_names) VALUES (?, ?, ?, ?, ?)",
                (
                    mkey,
                    space_name,
                    str(msg.get("sender_name") or ""),
                    f"{text}\n{original_text}" if original_text != text else text,
                    att_names,
                ),
            )

            conn.execute(
                "UPDATE spaces SET last_message_ms = MAX(last_message_ms, ?) WHERE space_key = ?",
                (ts_ms, f"{account}::{space_id}"),
            )

        return {"status": status, "message_key": mkey}

    def mark_deleted_remotely(
        self,
        account: str,
        space_id: str,
        live_message_ids: set[str],
        *,
        window_min_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Stamp `deleted_remotely_at` on vaulted messages that disappeared from a live window (never deletes)."""
        deleted: list[dict[str, Any]] = []
        stamp = now_iso()
        with self._connect() as conn:
            sql = (
                "SELECT * FROM messages WHERE account = ? AND space_id = ? "
                "AND (deleted_remotely_at IS NULL OR deleted_remotely_at = '')"
            )
            params: list[Any] = [account, space_id]
            if window_min_ms is not None:
                sql += " AND create_time_ms >= ?"
                params.append(int(window_min_ms))
            rows = conn.execute(sql, params).fetchall()
            for row in rows:
                if row["message_id"] not in live_message_ids:
                    conn.execute(
                        "UPDATE messages SET deleted_remotely_at = ? WHERE message_key = ?",
                        (stamp, row["message_key"]),
                    )
                    d = self._row_to_message(row)
                    d["deleted_remotely_at"] = stamp
                    deleted.append(d)
        return deleted

    def record_attachment_file(
        self,
        *,
        account: str,
        space_id: str,
        message_id: str,
        attachment_index: int,
        resource_name: str,
        file_name: str,
        content_type: str,
        data: bytes,
    ) -> dict[str, Any]:
        """Atomically save attachment bytes into the SHA-256 vault media store."""
        digest = sha256_bytes(data)
        safe_space = re.sub(r"[^A-Za-z0-9._-]+", "_", space_id).strip("_") or "space"
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", file_name or "attachment.bin").strip("_") or "file.bin"
        dest_dir = self.media_root / account / safe_space
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{digest[:16]}_{safe_name}"
        if not dest.exists() or dest.stat().st_size != len(data):
            tmp = dest.with_name(dest.name + ".part")
            tmp.write_bytes(data)
            os.replace(tmp, dest)

        akey = f"{account}::{message_id}::{attachment_index}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO attachments (
                    attachment_key, account, space_id, message_id, attachment_index,
                    resource_name, file_name, content_type, local_path, sha256, size_bytes, downloaded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(attachment_key) DO UPDATE SET
                    local_path = excluded.local_path,
                    sha256 = excluded.sha256,
                    size_bytes = excluded.size_bytes,
                    downloaded_at = excluded.downloaded_at
                """,
                (
                    akey,
                    account,
                    space_id,
                    message_id,
                    int(attachment_index),
                    resource_name,
                    file_name,
                    content_type,
                    str(dest),
                    digest,
                    len(data),
                    now_iso(),
                ),
            )
        return {
            "attachment_key": akey,
            "local_path": str(dest),
            "sha256": digest,
            "size_bytes": len(data),
            "file_name": file_name,
            "content_type": content_type,
        }

    def get_attachment_record(
        self, message_id: str, attachment_index: int = 0, account: str | None = None
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            if account:
                row = conn.execute(
                    "SELECT * FROM attachments WHERE account = ? AND message_id = ? AND attachment_index = ?",
                    (account, message_id, int(attachment_index)),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM attachments WHERE message_id = ? AND attachment_index = ? LIMIT 1",
                    (message_id, int(attachment_index)),
                ).fetchone()
            return dict(row) if row else None

    # ------------------------------------------------------------------
    # Queries (Privacy-Enforced)
    # ------------------------------------------------------------------

    def _row_to_message(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "message_key": row["message_key"],
            "account": row["account"],
            "account_email": row["account_email"],
            "space_id": row["space_id"],
            "space_name": row["space_name"],
            "message_id": row["message_id"],
            "thread_id": row["thread_id"],
            "sender_id": row["sender_id"],
            "sender_name": row["sender_name"],
            "sender_email": row["sender_email"],
            "sender_type": row["sender_type"],
            "is_outgoing": bool(row["is_outgoing"]),
            "create_time": row["create_time"],
            "create_time_ms": int(row["create_time_ms"] or 0),
            "timestamp": format_timestamp_ms(row["create_time_ms"]),
            "last_update_time": row["last_update_time"],
            "text": row["text"],
            "formatted_text": row["formatted_text"],
            "original_text": row["original_text"],
            "edit_history": json.loads(row["edit_history_json"] or "[]"),
            "deleted_remotely_at": row["deleted_remotely_at"],
            "mentions": json.loads(row["mentions_json"] or "[]"),
            "reactions": json.loads(row["reactions_json"] or "[]"),
            "attachments": json.loads(row["attachments_json"] or "[]"),
            "cards": json.loads(row["cards_json"] or "[]"),
        }

    def resolve_space(self, space_query: str, *, account: str | None = None) -> dict[str, Any] | None:
        q = space_query.strip().lower()
        with self._connect() as conn:
            sql = "SELECT * FROM spaces"
            params: list[Any] = []
            if account:
                sql += " WHERE account = ?"
                params.append(account)
            rows = conn.execute(sql, params).fetchall()
        exact = None
        partial = None
        for r in rows:
            sp = dict(r)
            if self.policy.is_account_ignored(sp["account"], sp.get("account_email")):
                continue
            sid = str(sp["space_id"]).lower()
            dname = str(sp["display_name"]).lower()
            if q in (sid, dname, sid.replace("spaces/", "")):
                exact = sp
                break
            if q in dname or q in sid:
                partial = partial or sp
        found = exact or partial
        if found:
            self.policy.ensure_space_allowed(found, account=found["account"])
        return found

    def list_spaces(
        self,
        *,
        account: str | None = None,
        search: str | None = None,
        space_type: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            sql = """
                SELECT s.*,
                       (SELECT COUNT(*) FROM messages m WHERE m.account = s.account AND m.space_id = s.space_id) AS message_count,
                       (SELECT COUNT(*) FROM attachments a WHERE a.account = s.account AND a.space_id = s.space_id) AS local_attachment_count
                FROM spaces s
                WHERE 1=1
            """
            params: list[Any] = []
            if account:
                sql += " AND s.account = ?"
                params.append(account)
            if space_type:
                sql += " AND UPPER(s.space_type) = ?"
                params.append(space_type.strip().upper())
            sql += " ORDER BY s.last_message_ms DESC, s.display_name ASC"
            rows = conn.execute(sql, params).fetchall()

        q = (search or "").strip().lower()
        out: list[dict[str, Any]] = []
        for r in rows:
            sp = dict(r)
            if self.policy.is_account_ignored(sp["account"], sp.get("account_email")):
                continue
            if self.policy.is_space_ignored(sp):
                continue
            display = self.policy.redact_text(sp["display_name"])
            if q and q not in display.lower() and q not in sp["space_id"].lower():
                continue
            out.append(
                {
                    "account": sp["account"],
                    "account_email": sp["account_email"],
                    "space_id": sp["space_id"],
                    "display_name": display,
                    "space_type": sp["space_type"],
                    "threaded": bool(sp["threaded"]),
                    "member_count": int(sp["member_count"] or 0),
                    "message_count": int(sp["message_count"] or 0),
                    "local_attachment_count": int(sp["local_attachment_count"] or 0),
                    "last_read_ms": int(sp["last_read_ms"] or 0),
                    "last_message_ms": int(sp["last_message_ms"] or 0),
                    "last_message_at": format_timestamp_ms(sp["last_message_ms"]),
                    "unread": int(sp["last_message_ms"] or 0) > int(sp["last_read_ms"] or 0),
                    "last_synced_at": sp["last_synced_at"],
                }
            )
            if len(out) >= limit:
                break
        return out

    def list_members(self, space_id: str, *, account: str | None = None) -> list[dict[str, Any]]:
        sp = self.resolve_space(space_id, account=account)
        target_sid = sp["space_id"] if sp else space_id
        target_acct = sp["account"] if sp else account
        self.policy.ensure_space_allowed(sp or target_sid, account=target_acct)
        with self._connect() as conn:
            if target_acct:
                rows = conn.execute(
                    "SELECT * FROM members WHERE account = ? AND space_id = ? ORDER BY display_name ASC",
                    (target_acct, target_sid),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM members WHERE space_id = ? ORDER BY display_name ASC",
                    (target_sid,),
                ).fetchall()
        out = []
        for r in rows:
            m = dict(r)
            if self.policy.is_sender_ignored([m.get("display_name"), m.get("email"), m.get("member_id")]):
                continue
            out.append(
                {
                    "member_id": m["member_id"],
                    "display_name": self.policy.redact_text(m["display_name"]),
                    "email": self.policy.redact_text(m["email"]),
                    "role": m["role"],
                    "member_type": m["member_type"],
                }
            )
        return out

    def get_messages(
        self,
        space: str,
        *,
        account: str | None = None,
        thread_id: str | None = None,
        since: str | int | None = None,
        until: str | int | None = None,
        sender: str | None = None,
        has_media: bool = False,
        include_deleted_remotely: bool = True,
        search: str | None = None,
        ascending: bool = False,
        limit: int | None = 50,
    ) -> dict[str, Any]:
        sp = self.resolve_space(space, account=account)
        if not sp:
            self.policy.ensure_space_allowed(space, account=account)
            raise LookupError(f"Space {space!r} not found in local vault.")

        since_ms = parse_timestamp_filter(since, end_of_day=False)
        until_ms = parse_timestamp_filter(until, end_of_day=True)

        sql = "SELECT * FROM messages WHERE account = ? AND space_id = ?"
        params: list[Any] = [sp["account"], sp["space_id"]]
        if thread_id:
            sql += " AND thread_id = ?"
            params.append(thread_id)
        if since_ms is not None:
            sql += " AND create_time_ms >= ?"
            params.append(since_ms)
        if until_ms is not None:
            sql += " AND create_time_ms <= ?"
            params.append(until_ms)
        if not include_deleted_remotely:
            sql += " AND (deleted_remotely_at IS NULL OR deleted_remotely_at = '')"
        sql += " ORDER BY create_time_ms ASC" if ascending else " ORDER BY create_time_ms DESC"

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        omitted = 0
        redactions_total = 0
        out: list[dict[str, Any]] = []
        s_filter = (sender or "").strip().lower()
        q_filter = (search or "").strip().lower()

        for r in rows:
            msg = self._row_to_message(r)
            if self.policy.is_message_ignored(msg):
                omitted += 1
                continue
            if has_media and not msg.get("attachments"):
                continue
            if s_filter:
                if s_filter == "me":
                    if not msg["is_outgoing"]:
                        continue
                else:
                    hay = f"{msg['sender_name']} {msg['sender_email']} {msg['sender_id']}".lower()
                    if s_filter not in hay:
                        continue
            red_msg, rcount = self.policy.redact_message(msg)
            redactions_total += rcount
            if q_filter:
                hay = (
                    f"{red_msg['text']} "
                    + " ".join(
                        f"{a.get('name', '')} {a.get('content_name', '')} {a.get('caption', '')}"
                        for a in red_msg.get("attachments", [])
                    )
                ).lower()
                if q_filter not in hay:
                    continue
            out.append(red_msg)
            if limit is not None and len(out) >= limit:
                break

        last_synced_at = str(sp.get("last_synced_at") or "")
        stale_seconds = self.space_sync_age_seconds(sp)
        return {
            "space": {
                "account": sp["account"],
                "space_id": sp["space_id"],
                "display_name": self.policy.redact_text(sp["display_name"]),
                "space_type": sp["space_type"],
                "last_synced_at": last_synced_at,
                "stale_seconds": stale_seconds,
            },
            "last_synced_at": last_synced_at,
            "stale_seconds": stale_seconds,
            "count": len(out),
            "messages": out,
            "privacy": {
                "ignoredMessagesOmitted": omitted,
                "redactionsApplied": redactions_total,
            },
        }

    def get_message(
        self,
        message_id: str,
        *,
        account: str | None = None,
        space_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Look up a single vaulted message by full `message_id` or short suffix, enforcing privacy policy."""
        mid = (message_id or "").strip()
        if not mid:
            return None
        with self._connect() as conn:
            sql = "SELECT * FROM messages WHERE message_id = ?"
            params: list[Any] = [mid]
            if account:
                sql += " AND account = ?"
                params.append(account)
            if space_id:
                sql += " AND space_id = ?"
                params.append(space_id)
            sql += " ORDER BY create_time_ms DESC LIMIT 1"
            row = conn.execute(sql, params).fetchone()

            if row is None and "/messages/" not in mid:
                sql2 = "SELECT * FROM messages WHERE message_id LIKE ? ESCAPE '\\'"
                escaped_mid = mid.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                params2: list[Any] = [f"%/messages/{escaped_mid}"]
                if account:
                    sql2 += " AND account = ?"
                    params2.append(account)
                if space_id:
                    sql2 += " AND space_id = ?"
                    params2.append(space_id)
                sql2 += " ORDER BY create_time_ms DESC LIMIT 1"
                row = conn.execute(sql2, params2).fetchone()

        if row is None:
            return None
        msg = self._row_to_message(row)
        self.policy.ensure_space_allowed({"space_id": msg["space_id"], "display_name": msg["space_name"]}, account=msg["account"])
        if self.policy.is_message_ignored(msg):
            raise PermissionError(f"Message {mid!r} is blocked by local privacy ignore policy.")
        return self.policy.redact_message(msg)[0]

    def update_message_reactions(
        self,
        account: str,
        message_id: str,
        reactions: list[dict[str, Any]],
    ) -> bool:
        """Refresh `reactions_json` on an existing vaulted message without altering edit history."""
        mid = (message_id or "").strip()
        if not account or not mid:
            return False
        mkey = f"{account}::{mid}"
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE messages SET reactions_json = ?, synced_at = ? WHERE message_key = ?",
                (json.dumps(list(reactions or []), ensure_ascii=False), now_iso(), mkey),
            )
            return cur.rowcount > 0

    def search_messages(
        self,
        query: str = "",
        *,
        account: str | None = None,
        space: str | None = None,
        thread_id: str | None = None,
        sender: str | None = None,
        since: str | int | None = None,
        until: str | int | None = None,
        has_media: bool = False,
        mentions_me: bool = False,
        regex: bool = False,
        context_messages: int = 0,
        offset: int = 0,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Direct FTS5 + regex search with inclusive dates, ±N context, and anti-oracle redaction."""
        since_ms = parse_timestamp_filter(since, end_of_day=False)
        until_ms = parse_timestamp_filter(until, end_of_day=True)
        ctx_n = max(0, min(10, int(context_messages)))
        compiled_rx = re.compile(query, re.IGNORECASE) if (regex and query) else None

        target_sp = self.resolve_space(space, account=account) if space else None
        if space and not target_sp:
            self.policy.ensure_space_allowed(space, account=account)
            return []

        sql = "SELECT * FROM messages WHERE 1=1"
        params: list[Any] = []
        if account:
            sql += " AND account = ?"
            params.append(account)
        if target_sp:
            sql += " AND account = ? AND space_id = ?"
            params.extend([target_sp["account"], target_sp["space_id"]])
        if thread_id:
            sql += " AND thread_id = ?"
            params.append(thread_id)
        if since_ms is not None:
            sql += " AND create_time_ms >= ?"
            params.append(since_ms)
        if until_ms is not None:
            sql += " AND create_time_ms <= ?"
            params.append(until_ms)

        # Use FTS5 narrowing for simple non-regex keyword queries (when redaction isn't rewriting terms into matches)
        if query and not regex and not self.policy.redaction_enabled:
            tokens = [t for t in re.findall(r"[A-Za-z0-9_]+", query) if len(t) >= 2]
            if tokens:
                fts_q = " AND ".join(f'"{t}"' for t in tokens)
                sql += " AND message_key IN (SELECT message_key FROM messages_fts WHERE messages_fts MATCH ?)"
                params.append(fts_q)

        sql += " ORDER BY create_time_ms DESC"

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        s_filter = (sender or "").strip().lower()
        q_low = query.lower()
        matched: list[dict[str, Any]] = []

        for r in rows:
            msg = self._row_to_message(r)
            if self.policy.is_message_ignored(msg):
                continue
            if has_media and not msg.get("attachments"):
                continue
            if mentions_me:
                acct_email = (msg.get("account_email") or "").lower()
                mentions = msg.get("mentions") or []
                is_mentioned = any(
                    (acct_email and acct_email in json.dumps(m).lower()) or "@all" in str(m).lower()
                    for m in mentions
                ) or (acct_email and f"@{acct_email.split('@')[0]}" in (msg.get("text") or "").lower())
                if not is_mentioned:
                    continue
            if s_filter:
                if s_filter == "me":
                    if not msg["is_outgoing"]:
                        continue
                else:
                    hay = f"{msg['sender_name']} {msg['sender_email']} {msg['sender_id']}".lower()
                    if s_filter not in hay:
                        continue

            # Anti-oracle: always evaluate query against the REDACTED message!
            red_msg, _ = self.policy.redact_message(msg)
            haystack = (
                f"{red_msg['text']}\n"
                + " ".join(
                    f"{a.get('name', '')} {a.get('content_name', '')} {a.get('caption', '')}"
                    for a in red_msg.get("attachments", [])
                )
            )
            if compiled_rx is not None:
                if not compiled_rx.search(haystack):
                    continue
            elif q_low:
                if q_low not in haystack.lower():
                    continue

            matched.append(red_msg)

        sliced = matched[max(0, int(offset)) : max(0, int(offset)) + max(1, int(limit))]
        if ctx_n <= 0:
            return sliced

        # Attach ±N surrounding non-ignored redacted messages from the same space
        enriched: list[dict[str, Any]] = []
        with self._connect() as conn:
            for item in sliced:
                before_rows = conn.execute(
                    """
                    SELECT * FROM messages
                    WHERE account = ? AND space_id = ? AND create_time_ms < ?
                    ORDER BY create_time_ms DESC LIMIT ?
                    """,
                    (item["account"], item["space_id"], item["create_time_ms"], ctx_n * 3),
                ).fetchall()
                after_rows = conn.execute(
                    """
                    SELECT * FROM messages
                    WHERE account = ? AND space_id = ? AND create_time_ms > ?
                    ORDER BY create_time_ms ASC LIMIT ?
                    """,
                    (item["account"], item["space_id"], item["create_time_ms"], ctx_n * 3),
                ).fetchall()

                before: list[dict[str, Any]] = []
                for br in before_rows:
                    bm = self._row_to_message(br)
                    if not self.policy.is_message_ignored(bm):
                        before.append(self.policy.redact_message(bm)[0])
                        if len(before) >= ctx_n:
                            break
                before.reverse()

                after: list[dict[str, Any]] = []
                for ar in after_rows:
                    am = self._row_to_message(ar)
                    if not self.policy.is_message_ignored(am):
                        after.append(self.policy.redact_message(am)[0])
                        if len(after) >= ctx_n:
                            break

                enriched.append({**item, "contextBefore": before, "contextAfter": after})
        return enriched

    def get_unread_digest(
        self,
        *,
        account: str | None = None,
        since: str = "24h",
        limit_per_space: int = 5,
    ) -> dict[str, Any]:
        """Build a calm, structured digest of unread spaces, @mentions, and recent activity."""
        spaces = self.list_spaces(account=account, limit=200)
        since_ms = parse_timestamp_filter(since, end_of_day=False) or 0
        unread_spaces: list[dict[str, Any]] = []
        mentions: list[dict[str, Any]] = []
        deleted_alerts: list[dict[str, Any]] = []

        with self._connect() as conn:
            for sp in spaces:
                cutoff = max(int(sp["last_read_ms"] or 0), since_ms)
                rows = conn.execute(
                    """
                    SELECT * FROM messages
                    WHERE account = ? AND space_id = ? AND create_time_ms >= ?
                    ORDER BY create_time_ms DESC LIMIT ?
                    """,
                    (sp["account"], sp["space_id"], cutoff, max(limit_per_space * 2, 10)),
                ).fetchall()
                recent_clean: list[dict[str, Any]] = []
                for r in rows:
                    m = self._row_to_message(r)
                    if self.policy.is_message_ignored(m):
                        continue
                    red, _ = self.policy.redact_message(m)
                    if red.get("deleted_remotely_at"):
                        deleted_alerts.append(red)
                    acct_email = (m.get("account_email") or "").lower()
                    if not m["is_outgoing"] and (
                        any(acct_email and acct_email in json.dumps(x).lower() for x in m.get("mentions", []))
                        or (acct_email and f"@{acct_email.split('@')[0]}" in (m.get("text") or "").lower())
                    ):
                        mentions.append(red)
                    if not m["is_outgoing"] and len(recent_clean) < limit_per_space:
                        recent_clean.append(red)
                if sp["unread"] or recent_clean:
                    unread_spaces.append(
                        {
                            **sp,
                            "recent_messages": recent_clean,
                        }
                    )

        return {
            "generated_at": now_iso(),
            "since": since,
            "total_spaces_scanned": len(spaces),
            "active_or_unread_spaces": len(unread_spaces),
            "mentions_count": len(mentions),
            "deleted_remotely_alerts": len(deleted_alerts),
            "spaces": unread_spaces,
            "mentions": mentions[:30],
            "deleted_alerts": deleted_alerts[:20],
        }

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            spaces_n = conn.execute("SELECT COUNT(*) FROM spaces").fetchone()[0]
            msgs_n = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            atts_n = conn.execute("SELECT COUNT(*) FROM attachments").fetchone()[0]
            del_n = conn.execute(
                "SELECT COUNT(*) FROM messages WHERE deleted_remotely_at IS NOT NULL AND deleted_remotely_at != ''"
            ).fetchone()[0]
            ed_n = conn.execute(
                "SELECT COUNT(*) FROM messages WHERE edit_history_json != '[]'"
            ).fetchone()[0]
        return {
            "vault_dir": str(self.vault_dir),
            "db_path": str(self.db_path),
            "spaces": int(spaces_n),
            "messages": int(msgs_n),
            "attachments": int(atts_n),
            "edited_messages_tracked": int(ed_n),
            "deleted_remotely_preserved": int(del_n),
        }

    # ------------------------------------------------------------------
    # Google Takeout Importer
    # ------------------------------------------------------------------

    def import_takeout(
        self,
        takeout_dir: str | Path,
        *,
        account: str = "takeout",
        account_email: str = "",
        import_media: bool = True,
    ) -> dict[str, Any]:
        """Import a Google Takeout 'Google Chat' export folder into the local SHA-256 FTS5 vault."""
        root = Path(takeout_dir).expanduser().resolve()
        if not root.exists():
            raise FileNotFoundError(f"Google Takeout path does not exist: {root}")

        msg_files = list(root.rglob("messages.json"))
        if not msg_files:
            raise FileNotFoundError(
                f"No Google Chat `messages.json` files found under {root}."
            )

        spaces_imported = 0
        messages_added = 0
        messages_updated = 0
        media_imported = 0

        for mf in msg_files:
            folder = mf.parent
            group_info_path = folder / "group_info.json"
            group_info: dict[str, Any] = {}
            if group_info_path.exists():
                try:
                    group_info = json.loads(group_info_path.read_text(encoding="utf-8"))
                except Exception:
                    group_info = {}

            space_id = f"spaces/takeout_{folder.name}"
            display_name = str(group_info.get("name") or folder.name)
            members_raw = group_info.get("members") or []
            space_type = "DIRECT_MESSAGE" if len(members_raw) == 2 and not group_info.get("name") else "SPACE"

            if self.policy.is_space_ignored({"space_id": space_id, "display_name": display_name}):
                continue

            self.upsert_space(
                account,
                {
                    "space_id": space_id,
                    "display_name": display_name,
                    "space_type": space_type,
                    "member_count": len(members_raw),
                },
                account_email=account_email,
            )
            if members_raw:
                self.upsert_members(
                    account,
                    space_id,
                    [
                        {
                            "member_id": str(m.get("email") or m.get("name") or f"member_{i}"),
                            "display_name": str(m.get("name") or ""),
                            "email": str(m.get("email") or ""),
                            "member_type": str(m.get("user_type") or "HUMAN"),
                        }
                        for i, m in enumerate(members_raw)
                        if isinstance(m, dict)
                    ],
                )
            spaces_imported += 1

            payload = json.loads(mf.read_text(encoding="utf-8"))
            raw_msgs = payload.get("messages") if isinstance(payload, dict) else payload
            if not isinstance(raw_msgs, list):
                continue

            for idx, item in enumerate(raw_msgs):
                if not isinstance(item, dict):
                    continue
                creator = item.get("creator") or {}
                sender_name = str(creator.get("name") or "")
                sender_email = str(creator.get("email") or "")
                created_raw = str(item.get("created_date") or "")
                ts_ms = parse_rfc3339_to_ms(created_raw)
                mid = str(item.get("message_id") or f"{space_id}/messages/takeout_{ts_ms}_{idx}")
                thread_id = str(item.get("topic_id") or "")
                text = str(item.get("text") or "")

                atts: list[dict[str, Any]] = []
                for aidx, af in enumerate(item.get("attached_files") or []):
                    if not isinstance(af, dict):
                        continue
                    export_name = str(af.get("export_name") or af.get("original_name") or "")
                    orig_name = str(af.get("original_name") or export_name)
                    att_entry: dict[str, Any] = {
                        "index": aidx,
                        "name": orig_name,
                        "content_name": orig_name,
                        "export_name": export_name,
                    }
                    if import_media and export_name:
                        cand = folder / export_name
                        if cand.exists() and cand.is_file():
                            rec = self.record_attachment_file(
                                account=account,
                                space_id=space_id,
                                message_id=mid,
                                attachment_index=aidx,
                                resource_name=f"takeout://{export_name}",
                                file_name=orig_name,
                                content_type="application/octet-stream",
                                data=cand.read_bytes(),
                            )
                            att_entry["local_path"] = rec["local_path"]
                            att_entry["sha256"] = rec["sha256"]
                            att_entry["size_bytes"] = rec["size_bytes"]
                            media_imported += 1
                    atts.append(att_entry)

                res = self.upsert_message(
                    account,
                    {
                        "space_id": space_id,
                        "space_name": display_name,
                        "message_id": mid,
                        "thread_id": thread_id,
                        "sender_id": sender_email or sender_name,
                        "sender_name": sender_name,
                        "sender_email": sender_email,
                        "sender_type": str(creator.get("user_type") or "HUMAN"),
                        "is_outgoing": bool(account_email and sender_email.lower() == account_email.lower()),
                        "create_time": created_raw,
                        "create_time_ms": ts_ms,
                        "text": text,
                        "formatted_text": text,
                        "attachments": atts,
                    },
                    account_email=account_email,
                )
                if res["status"] == "added":
                    messages_added += 1
                elif res["status"] == "edited":
                    messages_updated += 1

        return {
            "status": "imported",
            "account": account,
            "source_dir": str(root),
            "spaces_imported": spaces_imported,
            "messages_added": messages_added,
            "messages_updated": messages_updated,
            "media_imported": media_imported,
            "vault_stats": self.stats(),
        }
