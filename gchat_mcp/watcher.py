"""Declarative watch & trigger automation engine + local scheduled outbox for Roshi's Google Chat MCP.

Watches connected Google Chat spaces (or vaulted changes) for:
- `message_added`: Brand-new message arrived
- `message_edited`: Existing message was modified remotely (original preserved in vault)
- `message_deleted`: Previously seen message disappeared remotely (preserved in vault)
- `mention_received`: Message mentions you / `@all`

Executes one or more declarative actions (all template variables & `GCHAT_*` env vars redacted first):
- `reply`: Auto-reply inside the exact same Google Chat space & thread
- `react`: Auto-add an emoji reaction (e.g. `👀`, `✅`, `🙏`)
- `sync`: Sync space + media into local SHA-256 vault
- `export`: Incrementally export the space to JSON/Markdown/HTML
- `webhook`: Forward a redacted summary to a named Google Chat or HTTP webhook
- `antigravity_task`: Spawn an Antigravity conversation via local `ConversationService`
- `command`: Run any local CLI/Codex/Python script with redacted `GCHAT_*` env vars

Also includes the Local Scheduled Outbox Queue (`schedule_message`, `list_scheduled`,
`cancel_scheduled`, `process_outbox`) so messages can be dispatched on a future timestamp.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import threading
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from .client import GoogleChatClient
from .exporter import export_space
from .fast_probe import maybe_register_emissary_cadence, maybe_star_conversation
from .policy import DEFAULT_STATE_DIR, PrivacyPolicy
from .vault import ChatVault, format_timestamp_ms, now_iso, parse_timestamp_filter

VALID_EVENTS = ("message_added", "message_edited", "message_deleted", "mention_received")
VALID_ACTIONS = ("reply", "react", "sync", "export", "webhook", "antigravity_task", "command")


class _SafeDict(dict[str, str]):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


def _render_template(template: str, ctx: dict[str, Any]) -> str:
    safe = _SafeDict({k: ("" if v is None else str(v)) for k, v in ctx.items()})
    return template.format_map(safe)


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


class ChatWatchEngine:
    """Declarative rule engine, live background watcher, and scheduled outbox queue."""

    def __init__(
        self,
        client: GoogleChatClient,
        vault: ChatVault,
        policy: PrivacyPolicy,
        *,
        state_dir: Path | str | None = None,
    ) -> None:
        self.client = client
        self.vault = vault
        self.policy = policy
        env_dir = os.environ.get("ROSHI_GCHAT_STATE_DIR")
        base = Path(state_dir) if state_dir else (Path(env_dir) if env_dir else DEFAULT_STATE_DIR)
        self.rules_path = base / "watch_rules.json"
        self.state_path = base / "watch_state.json"
        self.outbox_path = base / "outbox.json"

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._poll_interval: float = 15.0
        self._last_poll_at: str = ""
        self._last_error: str = ""
        self._polls_completed: int = 0

    # ------------------------------------------------------------------
    # Rule Storage & CRUD
    # ------------------------------------------------------------------

    def _load_rules(self) -> list[dict[str, Any]]:
        if not self.rules_path.exists():
            return []
        try:
            data = json.loads(self.rules_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("rules"), list):
                return data["rules"]
            if isinstance(data, list):
                return data
        except Exception:
            pass
        return []

    def _save_rules(self, rules: list[dict[str, Any]]) -> None:
        _atomic_write_json(self.rules_path, {"version": 1, "updatedAt": now_iso(), "rules": rules})

    def _load_state(self) -> dict[str, Any]:
        default = {
            "version": 1,
            "cursorMs": None,
            "processedIds": [],
            "ruleCooldowns": {},
            "recentEvents": [],
        }
        if not self.state_path.exists():
            return default
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                default.update(raw)
        except Exception:
            pass
        return default

    def _save_state(self, state: dict[str, Any]) -> None:
        state["processedIds"] = state.get("processedIds", [])[-3000:]
        state["recentEvents"] = state.get("recentEvents", [])[-100:]
        _atomic_write_json(self.state_path, state)

    def list_rules(self) -> list[dict[str, Any]]:
        return self._load_rules()

    def add_rule(
        self,
        name: str,
        actions: list[dict[str, Any]],
        *,
        event_types: list[str] | None = None,
        account: str | None = None,
        space: str | None = None,
        thread_id: str | None = None,
        sender: str | None = None,
        contains: str | None = None,
        regex: str | None = None,
        has_media: bool = False,
        mentions_me: bool = False,
        include_outgoing: bool = False,
        cooldown_seconds: int = 10,
        enabled: bool = True,
        cadence: bool | dict[str, Any] = False,
        auto_star: bool = False,
        conversation_id: str | None = None,
        hot_space: bool = False,
    ) -> dict[str, Any]:
        if not name or not name.strip():
            raise ValueError("Rule 'name' cannot be empty.")
        if not actions or not isinstance(actions, list):
            raise ValueError("Rule must include at least one action.")
        ev_list = [e.strip() for e in (event_types or ["message_added"]) if e.strip()]
        for e in ev_list:
            if e not in VALID_EVENTS:
                raise ValueError(f"Invalid event_type {e!r}. Valid: {VALID_EVENTS}")
        if regex:
            re.compile(regex, re.IGNORECASE)

        if account and self.policy.is_account_ignored(account):
            raise PermissionError(f"Cannot create watch rule for ignored account {account!r}.")
        if space and self.policy.is_space_ignored(space):
            raise PermissionError(f"Cannot create watch rule for ignored space {space!r}.")
        if sender and self.policy.is_sender_ignored([sender]):
            raise PermissionError(f"Cannot create watch rule for ignored sender {sender!r}.")

        clean_actions: list[dict[str, Any]] = []
        for act in actions:
            if not isinstance(act, dict):
                raise ValueError("Each action must be an object with a 'type' field.")
            atype = str(act.get("type", "")).strip().lower()
            if atype not in VALID_ACTIONS:
                raise ValueError(f"Unsupported action type {atype!r}. Valid: {VALID_ACTIONS}")
            if atype == "reply" and not act.get("message"):
                raise ValueError("Action 'reply' requires 'message'.")
            if atype == "react" and not act.get("emoji"):
                raise ValueError("Action 'react' requires 'emoji'.")
            if atype == "webhook" and not act.get("webhook"):
                raise ValueError("Action 'webhook' requires 'webhook'.")
            if atype == "antigravity_task" and not act.get("prompt"):
                raise ValueError("Action 'antigravity_task' requires 'prompt'.")
            if atype == "command" and not act.get("command"):
                raise ValueError("Action 'command' requires 'command'.")
            ac = dict(act)
            ac["type"] = atype
            clean_actions.append(ac)

        cadence_reg = maybe_register_emissary_cadence(
            cadence,
            account=account.strip() if account else None,
            space=space.strip() if space else None,
            rule_name=name.strip(),
        )
        star_meta: dict[str, Any] = {"enabled": False}
        if auto_star:
            s_res = maybe_star_conversation(conversation_id, starred=True)
            star_meta = {
                "enabled": True,
                "conversationId": str(s_res.get("conversation_id") or conversation_id or ""),
                "status": str(s_res.get("status") or ""),
                "wasAlreadyStarred": bool(s_res.get("was_already_starred", False)),
                "autoStarred": bool(s_res.get("changed", False)),
            }

        rule: dict[str, Any] = {
            "id": f"rule-{uuid.uuid4().hex[:8]}",
            "name": name.strip(),
            "enabled": bool(enabled),
            "createdAt": now_iso(),
            "eventTypes": ev_list,
            "hotSpace": bool(hot_space or bool(space)),
            "match": {
                "account": account.strip() if account else None,
                "space": space.strip() if space else None,
                "threadId": thread_id.strip() if thread_id else None,
                "sender": sender.strip() if sender else None,
                "contains": contains if contains else None,
                "regex": regex if regex else None,
                "hasMedia": bool(has_media),
                "mentionsMe": bool(mentions_me),
                "includeOutgoing": bool(include_outgoing),
            },
            "cooldownSeconds": max(0, int(cooldown_seconds)),
            "actions": clean_actions,
        }
        if cadence:
            rule["cadence"] = cadence_reg
        if auto_star:
            rule["autoStar"] = star_meta
        with self._lock:
            rules = self._load_rules()
            rules.append(rule)
            self._save_rules(rules)
            state = self._load_state()
            if state.get("cursorMs") is None:
                state["cursorMs"] = int(time.time() * 1000)
                self._save_state(state)
        return rule

    @staticmethod
    def _should_unstar_for_rule(rules: list[dict[str, Any]], target: dict[str, Any]) -> str:
        meta = target.get("autoStar") if isinstance(target.get("autoStar"), dict) else {}
        if not meta.get("enabled") or not meta.get("autoStarred") or meta.get("wasAlreadyStarred"):
            return ""
        cid = str(meta.get("conversationId") or "").strip()
        if not cid:
            return ""
        for other in rules:
            if other.get("id") == target.get("id"):
                continue
            if not other.get("enabled", True):
                continue
            ometa = other.get("autoStar") if isinstance(other.get("autoStar"), dict) else {}
            if ometa.get("enabled") and str(ometa.get("conversationId") or "").strip() == cid:
                return ""
        return cid

    def toggle_rule(self, rule_id_or_name: str, enabled: bool) -> dict[str, Any]:
        unstar_cid = ""
        restar_cid = ""
        matched: dict[str, Any] | None = None
        with self._lock:
            rules = self._load_rules()
            for r in rules:
                if r.get("id") == rule_id_or_name or r.get("name", "").lower() == rule_id_or_name.lower():
                    r["enabled"] = bool(enabled)
                    matched = r
                    if not enabled:
                        unstar_cid = self._should_unstar_for_rule(rules, r)
                    else:
                        meta = r.get("autoStar") if isinstance(r.get("autoStar"), dict) else {}
                        if meta.get("enabled") and meta.get("conversationId"):
                            restar_cid = str(meta["conversationId"])
                    self._save_rules(rules)
                    break
        if matched is None:
            raise LookupError(f"Watch rule {rule_id_or_name!r} not found.")
        if unstar_cid:
            maybe_star_conversation(unstar_cid, starred=False)
            with self._lock:
                rules = self._load_rules()
                for r in rules:
                    if r.get("id") == matched.get("id") and isinstance(r.get("autoStar"), dict):
                        r["autoStar"]["status"] = "unstarred"
                        r["autoStar"]["autoStarred"] = False
                        matched = r
                        self._save_rules(rules)
                        break
        elif restar_cid:
            prior_status = str(
                (matched.get("autoStar") if isinstance(matched.get("autoStar"), dict) else {}).get("status") or ""
            )
            s_res = maybe_star_conversation(restar_cid, starred=True)
            if isinstance(matched.get("autoStar"), dict) and s_res.get("status") == "starred":
                with self._lock:
                    rules = self._load_rules()
                    for r in rules:
                        if r.get("id") == matched.get("id") and isinstance(r.get("autoStar"), dict):
                            r["autoStar"]["status"] = "starred"
                            if prior_status != "starred" or s_res.get("changed"):
                                r["autoStar"]["wasAlreadyStarred"] = bool(s_res.get("was_already_starred", False))
                                r["autoStar"]["autoStarred"] = bool(s_res.get("changed", False))
                            matched = r
                            self._save_rules(rules)
                            break
        return matched

    def delete_rule(self, rule_id_or_name: str) -> dict[str, Any]:
        unstar_cid = ""
        with self._lock:
            rules = self._load_rules()
            kept = []
            removed = None
            for r in rules:
                if removed is None and (
                    r.get("id") == rule_id_or_name or r.get("name", "").lower() == rule_id_or_name.lower()
                ):
                    removed = r
                else:
                    kept.append(r)
            if removed is None:
                raise LookupError(f"Watch rule {rule_id_or_name!r} not found.")
            unstar_cid = self._should_unstar_for_rule(kept, removed)
            self._save_rules(kept)
        unstar_res = maybe_star_conversation(unstar_cid, starred=False) if unstar_cid else None
        out: dict[str, Any] = {"deleted": True, "rule": removed}
        if unstar_res is not None:
            out["auto_unstar"] = unstar_res
        return out

    def hot_spaces(self, *, account: str | None = None, extra: list[str] | tuple[str, ...] | None = None) -> list[str]:
        """Collect hot spaces from explicit inputs and enabled watch rules for `account`."""
        ordered: list[str] = []
        seen: set[str] = set()

        def _add(val: str | None) -> None:
            s = str(val or "").strip()
            if s and s.lower() not in seen:
                seen.add(s.lower())
                ordered.append(s)

        for item in extra or ():
            _add(item)
        acct_low = (account or "").strip().lower()
        for r in self._load_rules():
            if not r.get("enabled", True):
                continue
            m = r.get("match") or {}
            r_acct = str(m.get("account") or "").strip().lower()
            if acct_low and r_acct and r_acct != acct_low:
                continue
            if r.get("hotSpace", True) and m.get("space"):
                _add(str(m["space"]))
        return ordered

    def fast_probe(
        self,
        *,
        account: str | None = None,
        hot_spaces: list[str] | tuple[str, ...] | None = None,
        force_all: bool = False,
        sync_changed_only: bool = True,
        download_media: bool = False,
        advance_cursor: bool = False,
    ) -> dict[str, Any]:
        """Run a fast sidebar unread-first + hot-space delta probe and return Emissary-compatible JSON."""
        eff_hot = self.hot_spaces(account=account, extra=hot_spaces)
        probe_res = self.client.fast_probe_spaces(
            account=account,
            hot_spaces=eff_hot,
            force_all=force_all,
            sync_changed_only=sync_changed_only,
            download_media=download_media,
        )
        new_check = self.check_new_messages(
            account=account,
            sync_first=False,
            advance_cursor=advance_cursor,
            include_outgoing=False,
            limit=50,
        )
        unseen_incoming: list[dict[str, Any]] = []
        unseen_ids: list[str] = []
        for msg in new_check.get("messages") or []:
            mid = str(msg.get("message_id") or "").strip()
            if mid:
                unseen_ids.append(mid)
            unseen_incoming.append(
                {
                    "space_id": str(msg.get("space_id") or ""),
                    "space_label": str(msg.get("space_name") or msg.get("space_id") or ""),
                    "message_id": mid,
                    "sender": str(msg.get("sender_name") or "Unknown"),
                    "preview": str(msg.get("text") or "").strip()[:220],
                    "message_ts": round(float(msg.get("create_time_ms") or 0) / 1000.0, 3)
                    if msg.get("create_time_ms")
                    else time.time(),
                }
            )
        out = dict(probe_res)
        out["hot_spaces"] = eff_hot
        out["unseen_incoming"] = unseen_incoming
        out["unseen_ids"] = unseen_ids
        out["new_activity"] = bool(
            probe_res.get("new_activity") or probe_res.get("any_changed") or unseen_incoming
        )
        self._last_poll_at = now_iso()
        return out

    def reset_cursor(self, since: str | int | None = None) -> dict[str, Any]:
        ts_ms = parse_timestamp_filter(since) if since is not None else int(time.time() * 1000)
        with self._lock:
            state = self._load_state()
            state["cursorMs"] = ts_ms
            state["processedIds"] = []
            self._save_state(state)
        return {"cursorMs": ts_ms, "cursor": format_timestamp_ms(ts_ms)}

    # ------------------------------------------------------------------
    # Event Detection & Evaluation
    # ------------------------------------------------------------------

    def check_new_messages(
        self,
        *,
        account: str | None = None,
        space: str | None = None,
        sync_first: bool = False,
        advance_cursor: bool = True,
        include_outgoing: bool = False,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Return only brand-new non-ignored redacted messages since the saved cursor."""
        if sync_first:
            if space:
                self.client.sync_space(space, account=account, download_media=False)
            else:
                self.client.sync_all_spaces(account=account, all_accounts=(account is None), download_media=False)

        with self._lock:
            state = self._load_state()
            cursor_ms = state.get("cursorMs")
            processed = set(state.get("processedIds", []))

            if cursor_ms is None:
                now_ms = int(time.time() * 1000)
                if advance_cursor:
                    state["cursorMs"] = now_ms
                    self._save_state(state)
                return {
                    "initialized": True,
                    "cursorMs": now_ms,
                    "cursor": format_timestamp_ms(now_ms),
                    "count": 0,
                    "messages": [],
                }

            candidates = self.vault.search_messages(
                query="",
                account=account,
                space=space,
                since=cursor_ms,
                limit=max(limit * 2, 100),
            )
            candidates.sort(key=lambda m: int(m.get("create_time_ms") or 0))
            new_msgs: list[dict[str, Any]] = []
            for m in candidates:
                if not include_outgoing and m.get("is_outgoing"):
                    continue
                if m["message_id"] in processed:
                    continue
                new_msgs.append(m)
                if len(new_msgs) >= limit:
                    break

            if advance_cursor and new_msgs:
                max_ts = max(
                    [int(cursor_ms)] + [int(m.get("create_time_ms") or 0) for m in new_msgs]
                )
                state["cursorMs"] = max_ts
                state["processedIds"].extend(m["message_id"] for m in new_msgs)
                self._save_state(state)

            return {
                "initialized": False,
                "cursorMs": state.get("cursorMs"),
                "cursor": format_timestamp_ms(state.get("cursorMs")),
                "count": len(new_msgs),
                "messages": new_msgs,
            }

    @staticmethod
    def _is_mention(msg: dict[str, Any]) -> bool:
        acct_email = (msg.get("account_email") or "").lower()
        mentions = msg.get("mentions") or []
        if any(
            (acct_email and acct_email in json.dumps(m).lower()) or "@all" in str(m).lower()
            for m in mentions
        ):
            return True
        if acct_email and f"@{acct_email.split('@')[0]}" in (msg.get("text") or "").lower():
            return True
        return False

    def _rule_matches(self, rule: dict[str, Any], event_type: str, msg: dict[str, Any]) -> bool:
        if not rule.get("enabled", True):
            return False
        ev_types = rule.get("eventTypes") or ["message_added"]
        if event_type not in ev_types:
            if not ("mention_received" in ev_types and event_type == "message_added" and self._is_mention(msg)):
                return False

        m = rule.get("match") or {}
        if not m.get("includeOutgoing", False) and msg.get("is_outgoing"):
            return False
        if m.get("account"):
            af = str(m["account"]).lower()
            if af not in (str(msg.get("account", "")).lower(), str(msg.get("account_email", "")).lower()):
                return False
        if m.get("space"):
            sf = str(m["space"]).lower()
            if not any(
                sf in str(x or "").lower()
                for x in (msg.get("space_id"), msg.get("space_name"))
            ):
                return False
        if m.get("threadId") and str(m["threadId"]).lower() not in str(msg.get("thread_id", "")).lower():
            return False
        if m.get("sender"):
            sn = str(m["sender"]).lower()
            if not any(
                sn in str(x or "").lower()
                for x in (msg.get("sender_name"), msg.get("sender_email"), msg.get("sender_id"))
            ):
                return False
        if m.get("hasMedia") and not msg.get("attachments"):
            return False
        if m.get("mentionsMe") and not self._is_mention(msg):
            return False

        hay = (
            f"{msg.get('text', '')}\n"
            + " ".join(str(a.get("content_name") or a.get("name") or "") for a in msg.get("attachments") or [])
        )
        if m.get("contains") and str(m["contains"]).lower() not in hay.lower():
            return False
        if m.get("regex") and not re.search(str(m["regex"]), hay, re.IGNORECASE):
            return False
        return True

    def _execute_action(
        self,
        rule: dict[str, Any],
        act: dict[str, Any],
        event_type: str,
        red_msg: dict[str, Any],
        *,
        dry_run: bool,
    ) -> dict[str, Any]:
        ctx = {
            "event_type": event_type,
            "account": str(red_msg.get("account") or ""),
            "space_id": str(red_msg.get("space_id") or ""),
            "space": str(red_msg.get("space_name") or red_msg.get("space_id") or ""),
            "thread_id": str(red_msg.get("thread_id") or ""),
            "message_id": str(red_msg.get("message_id") or ""),
            "sender": str(red_msg.get("sender_name") or "Unknown"),
            "sender_email": str(red_msg.get("sender_email") or ""),
            "timestamp": str(red_msg.get("timestamp") or red_msg.get("create_time") or ""),
            "body": str(red_msg.get("text") or ""),
            "attachment_paths": ", ".join(
                str(a.get("local_path") or "") for a in red_msg.get("attachments") or [] if a.get("local_path")
            ),
        }
        atype = act["type"]
        if dry_run:
            return {"rule_id": rule["id"], "rule_name": rule["name"], "action": atype, "dry_run": True, "context": ctx}

        if atype == "reply":
            msg_text = _render_template(str(act.get("message", "")), ctx)
            res = self.client.send_message(
                space=ctx["space_id"],
                text=msg_text,
                account=ctx["account"] or None,
                thread_name=ctx["thread_id"] or None,
                dry_run=False,
            )
            return {"rule_id": rule["id"], "action": atype, "result": res}

        if atype == "react":
            res = self.client.add_reaction(
                message_id=ctx["message_id"],
                emoji=str(act.get("emoji", "👀")),
                account=ctx["account"] or None,
                dry_run=False,
            )
            return {"rule_id": rule["id"], "action": atype, "result": res}

        if atype == "sync":
            res = self.client.sync_space(ctx["space_id"], account=ctx["account"] or None, download_media=True)
            return {"rule_id": rule["id"], "action": atype, "result": res}

        if atype == "export":
            res = export_space(
                self.vault,
                ctx["space_id"],
                account=ctx["account"] or None,
                output_dir=act.get("output_dir"),
            )
            return {"rule_id": rule["id"], "action": atype, "output_dir": res["outputDir"]}

        if atype == "webhook":
            msg_text = _render_template(
                str(act.get("message") or "[{space}] {sender}: {body}"), ctx
            )
            res = self.client.send_webhook_message(
                webhook=str(act["webhook"]),
                text=msg_text,
                thread_key=act.get("thread_key"),
                dry_run=False,
            )
            return {"rule_id": rule["id"], "action": atype, "result": res}

        if atype == "antigravity_task":
            ls_addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "")
            csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "")
            prompt_text = _render_template(str(act.get("prompt", "")), ctx)
            title_text = _render_template(str(act.get("title") or "Google Chat: {space}"), ctx)
            if not ls_addr:
                return {
                    "rule_id": rule["id"],
                    "action": atype,
                    "status": "skipped_no_antigravity_ls",
                    "prompt": prompt_text,
                }
            payload = json.dumps(
                {
                    "title": title_text,
                    "model": act.get("model", "flash"),
                    "tags": ["roshi-google-chat-mcp", event_type],
                    "prompt": [{"text": prompt_text}],
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"http://{ls_addr}/product.v1.ConversationService/CreateConversation",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Connect-Protocol-Version": "1",
                    "x-antigravity-csrf-token": csrf,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            return {"rule_id": rule["id"], "action": atype, "conversation": body}

        if atype == "command":
            cmd_str = _render_template(str(act.get("command", "")), ctx)
            env = dict(os.environ)
            for k, v in ctx.items():
                env[f"GCHAT_{k.upper()}"] = v
            proc = subprocess.run(cmd_str, shell=True, capture_output=True, text=True, env=env, timeout=120)
            return {
                "rule_id": rule["id"],
                "action": atype,
                "returncode": proc.returncode,
                "stdout": proc.stdout[:500],
                "stderr": proc.stderr[:500],
            }

        raise ValueError(f"Unsupported action type: {atype!r}")

    def run_once(
        self,
        *,
        account: str | None = None,
        space: str | None = None,
        sync_first: bool = False,
        fast_probe: bool = False,
        hot_spaces: list[str] | tuple[str, ...] | None = None,
        dry_run: bool = False,
        process_scheduled: bool = True,
    ) -> dict[str, Any]:
        """Evaluate enabled watch rules once against newly arrived messages and dispatch due scheduled sends."""
        probe_summary: dict[str, Any] | None = None
        if sync_first and fast_probe and not space:
            probe_summary = self.fast_probe(
                account=account,
                hot_spaces=hot_spaces,
                advance_cursor=False,
            )
            sync_first_for_check = False
        else:
            sync_first_for_check = sync_first
        check = self.check_new_messages(
            account=account,
            space=space,
            sync_first=sync_first_for_check,
            advance_cursor=not dry_run,
            include_outgoing=True,
            limit=100,
        )
        rules = [r for r in self._load_rules() if r.get("enabled", True)]
        state = self._load_state()
        cooldowns: dict[str, float] = state.get("ruleCooldowns", {})
        triggered: list[dict[str, Any]] = []
        now_ts = time.time()

        for msg in check["messages"]:
            event_type = "message_deleted" if msg.get("deleted_remotely_at") else (
                "message_edited" if msg.get("edit_history") else "message_added"
            )
            for rule in rules:
                if not self._rule_matches(rule, event_type, msg):
                    continue
                cd_key = f"{rule['id']}::{msg.get('space_id', '')}"
                last_fired = float(cooldowns.get(cd_key, 0.0))
                if (now_ts - last_fired) < float(rule.get("cooldownSeconds", 0)):
                    continue
                for act in rule.get("actions") or []:
                    try:
                        outcome = self._execute_action(rule, act, event_type, msg, dry_run=dry_run)
                        triggered.append(outcome)
                    except Exception as exc:
                        triggered.append(
                            {"rule_id": rule["id"], "action": act.get("type"), "error": str(exc)}
                        )
                if not dry_run:
                    cooldowns[cd_key] = now_ts

        if not dry_run:
            state["ruleCooldowns"] = cooldowns
            if triggered:
                state["recentEvents"].append(
                    {"at": now_iso(), "triggered": len(triggered)}
                )
            self._save_state(state)

        outbox_res = self.process_outbox(dry_run=dry_run) if process_scheduled else None

        self._last_poll_at = now_iso()
        self._polls_completed += 1
        out: dict[str, Any] = {
            "checked_at": self._last_poll_at,
            "dry_run": dry_run,
            "new_messages": check["count"],
            "active_rules": len(rules),
            "triggered_count": len(triggered),
            "triggered": triggered,
            "outbox": outbox_res,
        }
        if probe_summary is not None:
            out["fast_probe"] = {
                "elapsed_seconds": probe_summary.get("elapsed_seconds"),
                "checked_spaces": probe_summary.get("checked_spaces"),
                "skipped_spaces": probe_summary.get("skipped_spaces"),
                "changed_spaces": probe_summary.get("changed_spaces"),
                "any_changed": probe_summary.get("any_changed"),
                "sidebar_probe": probe_summary.get("sidebar_probe"),
            }
        return out

    # ------------------------------------------------------------------
    # Local Scheduled Outbox Queue
    # ------------------------------------------------------------------

    def _load_outbox(self) -> list[dict[str, Any]]:
        if not self.outbox_path.exists():
            return []
        try:
            data = json.loads(self.outbox_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save_outbox(self, jobs: list[dict[str, Any]]) -> None:
        _atomic_write_json(self.outbox_path, jobs)

    def schedule_message(
        self,
        *,
        text: str,
        space: str | None = None,
        webhook: str | None = None,
        account: str | None = None,
        thread_name: str | None = None,
        thread_key: str | None = None,
        send_at: str | None = None,
        delay_minutes: float | None = None,
    ) -> dict[str, Any]:
        """Queue a Google Chat message for scheduled delivery at a future time."""
        if not space and not webhook:
            raise ValueError("Provide either `space` or `webhook` for scheduled delivery.")
        if not text.strip():
            raise ValueError("Scheduled message text cannot be empty.")

        self.policy.ensure_send_allowed(
            account=account,
            space=space or webhook,
            thread_id=thread_name or thread_key,
            text=text,
        )

        now_ms = int(time.time() * 1000)
        if delay_minutes is not None:
            send_at_ms = now_ms + int(max(0.0, float(delay_minutes)) * 60_000)
        elif send_at:
            parsed = parse_timestamp_filter(send_at, end_of_day=False)
            if not parsed:
                raise ValueError(f"Could not parse send_at={send_at!r}")
            send_at_ms = parsed
        else:
            raise ValueError("Provide either `send_at` (ISO datetime) or `delay_minutes`.")

        job = {
            "id": f"sched-{uuid.uuid4().hex[:8]}",
            "status": "pending",
            "account": account,
            "space": space,
            "webhook": webhook,
            "thread_name": thread_name,
            "thread_key": thread_key,
            "text": text,
            "send_at_ms": send_at_ms,
            "send_at": format_timestamp_ms(send_at_ms),
            "created_at": now_iso(),
            "sent_at": "",
            "error": "",
        }
        with self._lock:
            jobs = self._load_outbox()
            jobs.append(job)
            self._save_outbox(jobs)
        return job

    def list_scheduled(self, *, status: str | None = None) -> list[dict[str, Any]]:
        jobs = self._load_outbox()
        if status:
            st = status.strip().lower()
            jobs = [j for j in jobs if str(j.get("status", "")).lower() == st]
        return jobs

    def cancel_scheduled(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            jobs = self._load_outbox()
            for j in jobs:
                if j.get("id") == job_id:
                    if j.get("status") != "pending":
                        raise ValueError(f"Scheduled job {job_id!r} is already {j.get('status')!r}.")
                    j["status"] = "cancelled"
                    self._save_outbox(jobs)
                    return j
        raise LookupError(f"Scheduled job {job_id!r} not found.")

    def process_outbox(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Dispatch all due pending scheduled messages whose `send_at_ms <= now`."""
        now_ms = int(time.time() * 1000)
        dispatched: list[dict[str, Any]] = []
        with self._lock:
            jobs = self._load_outbox()
            changed = False
            for j in jobs:
                if j.get("status") != "pending":
                    continue
                if int(j.get("send_at_ms") or 0) > now_ms:
                    continue
                if dry_run:
                    dispatched.append({"id": j["id"], "dry_run": True, "space": j.get("space"), "webhook": j.get("webhook")})
                    continue
                try:
                    if j.get("webhook"):
                        res = self.client.send_webhook_message(
                            webhook=j["webhook"],
                            text=j["text"],
                            thread_key=j.get("thread_key"),
                            dry_run=False,
                        )
                    else:
                        res = self.client.send_message(
                            space=str(j["space"]),
                            text=j["text"],
                            account=j.get("account"),
                            thread_name=j.get("thread_name"),
                            thread_key=j.get("thread_key"),
                            dry_run=False,
                        )
                    j["status"] = "sent"
                    j["sent_at"] = now_iso()
                    j["error"] = ""
                    dispatched.append({"id": j["id"], "status": "sent", "result": res})
                except Exception as exc:
                    j["status"] = "failed"
                    j["error"] = str(exc)
                    dispatched.append({"id": j["id"], "status": "failed", "error": str(exc)})
                changed = True
            if changed:
                self._save_outbox(jobs)
        return {"due_count": len(dispatched), "dry_run": dry_run, "dispatched": dispatched}

    # ------------------------------------------------------------------
    # Live Background Daemon
    # ------------------------------------------------------------------

    def start(
        self,
        *,
        poll_interval_seconds: float = 15.0,
        account: str | None = None,
        sync_first: bool = True,
        fast_probe: bool = False,
        hot_spaces: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        if self._thread and self._thread.is_alive():
            return self.status()
        self._poll_interval = max(3.0, float(poll_interval_seconds))
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.run_once(
                        account=account,
                        sync_first=sync_first,
                        fast_probe=fast_probe,
                        hot_spaces=hot_spaces,
                        dry_run=False,
                        process_scheduled=True,
                    )
                    self._last_error = ""
                except Exception as exc:
                    self._last_error = str(exc)
                self._stop_event.wait(self._poll_interval)

        self._thread = threading.Thread(target=_loop, name="roshi-gchat-watcher", daemon=True)
        self._thread.start()
        return self.status()

    def stop(self) -> dict[str, Any]:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        return self.status()

    def status(self) -> dict[str, Any]:
        state = self._load_state()
        outbox = self._load_outbox()
        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "poll_interval_seconds": self._poll_interval,
            "polls_completed": self._polls_completed,
            "last_poll_at": self._last_poll_at,
            "last_error": self._last_error,
            "rule_count": len(self._load_rules()),
            "cursorMs": state.get("cursorMs"),
            "cursor": format_timestamp_ms(state.get("cursorMs")),
            "pending_scheduled_messages": sum(1 for j in outbox if j.get("status") == "pending"),
            "rules_path": str(self.rules_path),
            "state_path": str(self.state_path),
            "outbox_path": str(self.outbox_path),
        }
