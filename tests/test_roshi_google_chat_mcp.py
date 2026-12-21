"""Automated test suite for Roshi's Google Chat MCP.

Runs 100% isolated inside temporary directories with mocked HTTP transports —
never touches real user accounts, ~/.roshi-google-chat-mcp/, or ~/RoshiGoogleChat/.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

import httpx

from gchat_mcp import __version__
from gchat_mcp.auth import (
    AccountProfile,
    AccountStore,
    get_env_access_token,
    get_env_sources_summary,
    get_env_webhook_url,
    get_valid_bearer_token,
    mask_webhook_url,
    setup_oauth_client,
    write_antigravity_oauth_auth_json,
)
from gchat_mcp.client import GoogleChatClient, build_card_v2
from gchat_mcp.exporter import export_space, resume_export
from gchat_mcp.policy import PolicyLockedError, PrivacyPolicy
from gchat_mcp.vault import ChatVault
from gchat_mcp.watcher import ChatWatchEngine

REPO_ROOT = Path(__file__).resolve().parent.parent
_ISOLATED_ENV_KEYS = (
    "ROSHI_ACCOUNT",
    "AGY_ACCOUNT",
    "GCHAT_ACCESS_TOKEN",
    "GCLI_ACCESS_TOKEN",
    "GCHAT_WEBHOOK_URL",
    "ROSHI_DOTENV_PATH",
    "ROSHI_ANTIGRAVITY_PLUGIN_DIR",
    "ROSHI_GCHAT_STATE_DIR",
)


class TestRoshiGoogleChatMCP(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.vault_dir = self.root / "vault"
        self.export_dir = self.root / "exports"

        self._saved_env = {k: os.environ.get(k) for k in _ISOLATED_ENV_KEYS}
        for k in _ISOLATED_ENV_KEYS:
            os.environ.pop(k, None)
        os.environ["ROSHI_DOTENV_PATH"] = str(self.root / "nonexistent.env")
        os.environ["ROSHI_ANTIGRAVITY_PLUGIN_DIR"] = str(self.root / "missing_plugin_dir")

        self.policy = PrivacyPolicy(path=self.state_dir / "privacy_policy.json")
        self.store = AccountStore(state_dir=self.state_dir)
        self.vault = ChatVault(vault_dir=self.vault_dir, policy=self.policy)

    def tearDown(self) -> None:
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def _seed_sample_messages(self) -> None:
        self.vault.upsert_space(
            "work",
            {
                "space_id": "spaces/AAA111",
                "display_name": "Sangha Engineering",
                "space_type": "SPACE",
                "last_read_ms": 1780272000000,
            },
            account_email="roshi@example.com",
        )
        self.vault.upsert_space(
            "work",
            {
                "space_id": "spaces/PRIV999",
                "display_name": "Attorney Privileged",
                "space_type": "SPACE",
            },
            account_email="roshi@example.com",
        )
        msgs = [
            {
                "space_id": "spaces/AAA111",
                "space_name": "Sangha Engineering",
                "message_id": "spaces/AAA111/messages/m1",
                "thread_id": "spaces/AAA111/threads/t1",
                "sender_id": "users/johanna",
                "sender_name": "Johanna",
                "sender_email": "johanna@example.com",
                "create_time": "2026-06-15T10:00:00Z",
                "create_time_ms": 1781517600000,
                "text": "Morning Roshi! Context before the receipt.",
            },
            {
                "space_id": "spaces/AAA111",
                "space_name": "Sangha Engineering",
                "message_id": "spaces/AAA111/messages/m2",
                "thread_id": "spaces/AAA111/threads/t1",
                "sender_id": "users/johanna",
                "sender_name": "Johanna",
                "sender_email": "johanna@example.com",
                "create_time": "2026-06-15T10:01:00Z",
                "create_time_ms": 1781517660000,
                "text": "Here is the temple invoice. SSN 123-45-6789, order 1234567890123456, card 4111-1111-1111-1111, secret sk-supersecretkey1234567890",
                "mentions": [{"display_name": "Roshi", "email": "roshi@example.com"}],
                "attachments": [
                    {
                        "index": 0,
                        "name": "invoice.txt",
                        "content_name": "invoice.txt",
                        "content_type": "text/plain",
                    }
                ],
                "reactions": [{"emoji": "🙏", "count": 2}],
            },
            {
                "space_id": "spaces/AAA111",
                "space_name": "Sangha Engineering",
                "message_id": "spaces/AAA111/messages/m3",
                "thread_id": "spaces/AAA111/threads/t1",
                "sender_id": "users/roshi",
                "sender_name": "Roshi",
                "sender_email": "roshi@example.com",
                "is_outgoing": True,
                "create_time": "2026-06-15T10:02:00Z",
                "create_time_ms": 1781517720000,
                "text": "Received with gratitude — context after the receipt.",
            },
            {
                "space_id": "spaces/PRIV999",
                "space_name": "Attorney Privileged",
                "message_id": "spaces/PRIV999/messages/p1",
                "thread_id": "spaces/PRIV999/threads/tp1",
                "sender_id": "users/counsel",
                "sender_name": "Counsel",
                "sender_email": "counsel@law.example",
                "create_time": "2026-06-15T11:00:00Z",
                "create_time_ms": 1781521200000,
                "text": "Confidential legal memo.",
            },
        ]
        for m in msgs:
            self.vault.upsert_message("work", m, account_email="roshi@example.com")
        self.vault.record_attachment_file(
            account="work",
            space_id="spaces/AAA111",
            message_id="spaces/AAA111/messages/m2",
            attachment_index=0,
            resource_name="res/inv0",
            file_name="invoice.txt",
            content_type="text/plain",
            data=b"Invoice #42 - Paid in full",
        )

    def test_1_privacy_ignore_redaction_anti_oracle_and_lock(self) -> None:
        self._seed_sample_messages()
        self.policy.add_ignore("spaces", "Attorney*")
        self.policy.enable_redaction_preset("ssn")
        self.policy.enable_redaction_preset("credit_card")
        self.policy.enable_redaction_preset("secrets")
        self.policy.add_redaction_term("temple", replacement="[REDACTED:PLACE]", whole_word=True)

        # Ignored space hidden from list_spaces and raises PermissionError on direct read
        spaces = self.vault.list_spaces()
        self.assertEqual([s["space_id"] for s in spaces], ["spaces/AAA111"])
        with self.assertRaises(PermissionError):
            self.vault.get_messages("Attorney Privileged")

        # Redaction checks: SSN, Luhn card, secrets, custom term redacted; non-Luhn order number untouched
        hits = self.vault.search_messages("invoice", context_messages=1)
        self.assertEqual(len(hits), 1)
        txt = hits[0]["text"]
        self.assertIn("[REDACTED:SSN]", txt)
        self.assertIn("[REDACTED:CARD]", txt)
        self.assertIn("[REDACTED:SECRET]", txt)
        self.assertIn("[REDACTED:PLACE]", txt)
        self.assertIn("1234567890123456", txt)  # Not Luhn-valid, preserved!
        self.assertEqual(len(hits[0]["contextBefore"]), 1)
        self.assertEqual(len(hits[0]["contextAfter"]), 1)

        # Anti-oracle: searching for a redacted secret returns 0 hits
        self.assertEqual(self.vault.search_messages("123-45-6789"), [])
        self.assertEqual(self.vault.search_messages("sk-supersecretkey1234567890"), [])

        # Policy lock: additions allowed, removals/weakening raise PolicyLockedError
        self.policy.set_locked(True)
        self.policy.add_ignore("keywords", "topsecret")
        with self.assertRaises(PolicyLockedError):
            self.policy.remove_ignore("spaces", "Attorney*", allow_when_locked=False)
        with self.assertRaises(PolicyLockedError):
            self.policy.disable_redaction_preset("ssn", allow_when_locked=False)
        with self.assertRaises(PolicyLockedError):
            self.policy.set_redaction_enabled(False, allow_when_locked=False)

    def test_2_vault_edit_history_and_remote_deletion_shield(self) -> None:
        self._seed_sample_messages()

        # Simulate remote edit of m1
        res = self.vault.upsert_message(
            "work",
            {
                "space_id": "spaces/AAA111",
                "space_name": "Sangha Engineering",
                "message_id": "spaces/AAA111/messages/m1",
                "thread_id": "spaces/AAA111/threads/t1",
                "sender_id": "users/johanna",
                "sender_name": "Johanna",
                "sender_email": "johanna@example.com",
                "create_time": "2026-06-15T10:00:00Z",
                "create_time_ms": 1781517600000,
                "text": "Morning Roshi! Edited message text.",
            },
            account_email="roshi@example.com",
        )
        self.assertEqual(res["status"], "edited")

        # Simulate m3 disappearing remotely while m1 and m2 remain
        deleted = self.vault.mark_deleted_remotely(
            "work",
            "spaces/AAA111",
            live_message_ids={"spaces/AAA111/messages/m1", "spaces/AAA111/messages/m2"},
        )
        self.assertEqual(len(deleted), 1)
        self.assertEqual(deleted[0]["message_id"], "spaces/AAA111/messages/m3")

        msgs = self.vault.get_messages("spaces/AAA111", ascending=True)["messages"]
        self.assertEqual(len(msgs), 3)  # m3 is STILL preserved!
        self.assertEqual(msgs[0]["original_text"], "Morning Roshi! Context before the receipt.")
        self.assertEqual(len(msgs[0]["edit_history"]), 1)
        self.assertTrue(bool(msgs[2]["deleted_remotely_at"]))

        # Unread digest surfaces @mentions and deleted-remotely alert
        digest = self.vault.get_unread_digest(since="2026-06-01")
        self.assertEqual(digest["mentions_count"], 1)
        self.assertEqual(digest["deleted_remotely_alerts"], 1)

    def test_3_takeout_import(self) -> None:
        tk = self.root / "Takeout" / "Google Chat" / "Groups" / "Space_Sangha"
        tk.mkdir(parents=True)
        (tk / "group_info.json").write_text(
            json.dumps(
                {
                    "name": "Temple Sangha",
                    "members": [
                        {"name": "Roshi", "email": "roshi@example.com", "user_type": "Human"},
                        {"name": "Johanna", "email": "johanna@example.com", "user_type": "Human"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        (tk / "sutra.txt").write_text("Form is emptiness, emptiness is form.", encoding="utf-8")
        (tk / "messages.json").write_text(
            json.dumps(
                {
                    "messages": [
                        {
                            "creator": {"name": "Johanna", "email": "johanna@example.com", "user_type": "Human"},
                            "created_date": "Friday, June 5, 2026 at 3:14:00 PM UTC",
                            "text": "Sharing the automation sutra!",
                            "topic_id": "topic_001",
                            "attached_files": [{"original_name": "sutra.txt", "export_name": "sutra.txt"}],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        res = self.vault.import_takeout(self.root / "Takeout", account="archive", account_email="roshi@example.com")
        self.assertEqual(res["spaces_imported"], 1)
        self.assertEqual(res["messages_added"], 1)
        self.assertEqual(res["media_imported"], 1)
        hits = self.vault.search_messages("automation sutra", account="archive")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["space_name"], "Temple Sangha")

    def test_4_crash_safe_export_and_resume(self) -> None:
        self._seed_sample_messages()
        self.policy.enable_redaction_preset("ssn")
        out_dir = self.export_dir / "Sangha"

        # Seed a leftover .part file to verify cleanup
        (out_dir / "media").mkdir(parents=True, exist_ok=True)
        stale_part = out_dir / "media" / "interrupted.bin.part"
        stale_part.write_bytes(b"corrupt")

        res1 = export_space(self.vault, "Sangha Engineering", output_dir=out_dir)
        self.assertFalse(stale_part.exists())
        self.assertEqual(res1["messageCount"], 3)
        self.assertEqual(res1["attachments"]["newlyExported"], 1)

        # Ensure zero SSN leak across JSON, Markdown, and HTML
        for fname in ("messages.json", "chat.md", "index.html"):
            content = (out_dir / fname).read_text(encoding="utf-8")
            self.assertNotIn("123-45-6789", content)
            self.assertIn("[REDACTED:SSN]", content)

        # Delete exported media file on disk and add a new message, then resume_export!
        exported_media = list((out_dir / "media").glob("*invoice.txt"))[0]
        exported_media.unlink()
        self.vault.upsert_message(
            "work",
            {
                "space_id": "spaces/AAA111",
                "space_name": "Sangha Engineering",
                "message_id": "spaces/AAA111/messages/m4",
                "thread_id": "spaces/AAA111/threads/t2",
                "sender_name": "Johanna",
                "create_time": "2026-06-16T09:00:00Z",
                "create_time_ms": 1781600400000,
                "text": "Follow-up after resume.",
            },
            account_email="roshi@example.com",
        )
        res2 = resume_export(self.vault, out_dir, expand_until_to_now=True)
        self.assertTrue(exported_media.exists())
        self.assertEqual(res2["resumeInfo"]["repairedMissingOrCorruptFiles"], 1)
        self.assertEqual(res2["newMessagesAdded"], 1)
        self.assertEqual(res2["messageCount"], 4)

    def test_5_mocked_rest_api_webhooks_cards_and_watch_outbox(self) -> None:
        recorded_requests: list[tuple[str, str, bytes]] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            recorded_requests.append((request.method, str(request.url), request.content))
            path = request.url.path
            if request.method == "GET" and path.endswith("/v1/spaces"):
                return httpx.Response(
                    200,
                    json={"spaces": [{"name": "spaces/S1", "displayName": "Monastery Ops", "spaceType": "SPACE"}]},
                )
            if request.method == "GET" and path.endswith("/v1/spaces/S1/messages"):
                return httpx.Response(
                    200,
                    json={
                        "messages": [
                            {
                                "name": "spaces/S1/messages/msg1",
                                "space": {"name": "spaces/S1"},
                                "thread": {"name": "spaces/S1/threads/th1"},
                                "sender": {"name": "users/j1", "displayName": "Johanna", "email": "johanna@example.com"},
                                "createTime": "2026-06-20T12:00:00Z",
                                "text": "Urgent meditation bell test",
                            }
                        ]
                    },
                )
            if request.method == "GET" and path.endswith("/spaceReadState"):
                return httpx.Response(200, json={"lastReadTime": "2026-06-20T11:00:00Z"})
            if request.method == "POST" and path.endswith("/attachments:upload"):
                return httpx.Response(200, json={"attachmentDataRef": {"attachmentUploadToken": "tok-123"}})
            if request.method == "POST" and path.endswith("/messages"):
                return httpx.Response(
                    200,
                    json={
                        "name": "spaces/S1/messages/sent99",
                        "space": {"name": "spaces/S1"},
                        "thread": {"name": "spaces/S1/threads/th1"},
                        "sender": {"name": "users/me", "displayName": "Roshi", "email": "roshi@example.com"},
                        "createTime": "2026-06-20T12:01:00Z",
                        "text": json.loads(request.content.decode("utf-8")).get("text", ""),
                    },
                )
            if request.method == "POST" and path.endswith("/reactions"):
                return httpx.Response(200, json={"name": "spaces/S1/messages/msg1/reactions/r1"})
            return httpx.Response(404, text="not found")

        transport = httpx.MockTransport(_handler)
        profile = self.store.upsert_account(
            AccountProfile(alias="work", mode="oauth", email="roshi@example.com"),
            make_default=True,
        )
        self.store.save_token(profile, {"access_token": "fake-token", "expires_at": int(time.time()) + 3600})

        client = GoogleChatClient(
            store=self.store,
            policy=self.policy,
            vault=self.vault,
            http_client_factory=lambda: httpx.Client(transport=transport),
        )

        # List + Sync
        listed = client.list_spaces(account="work")
        self.assertEqual(listed["count"], 1)
        synced = client.sync_space("spaces/S1", account="work")
        self.assertEqual(synced["added"], 1)

        # Dry-run send + live send with attachment & Card v2
        sample_file = self.root / "note.txt"
        sample_file.write_text("Mindful note", encoding="utf-8")
        preview = client.send_message("Monastery Ops", "Preview", dry_run=True)
        self.assertTrue(preview["dry_run"])

        cards = build_card_v2(
            title="Daily Sangha Digest",
            subtitle="All spaces calm",
            body_text="Zero unresolved blockers.",
            key_values=[{"label": "Status", "value": "Green"}],
            buttons=[{"text": "Open Docs", "url": "https://example.com"}],
        )
        sent = client.send_message(
            "Monastery Ops",
            "Live reply",
            thread_name="spaces/S1/threads/th1",
            attachments=[str(sample_file)],
            cards_v2=cards,
            dry_run=False,
        )
        self.assertEqual(sent["status"], "sent")
        self.assertTrue(any("/attachments:upload" in url for _, url, _ in recorded_requests))

        # Webhook registry masks secret token
        hook_url = "https://chat.googleapis.com/v1/spaces/S1/messages?key=SECRETKEY&token=SECRETTOK"
        saved_hook = self.store.add_webhook("ops", hook_url, "Ops alerts")
        self.assertNotIn("SECRETKEY", saved_hook["masked_url"])
        self.assertNotIn("SECRETTOK", saved_hook["masked_url"])
        self.assertEqual(mask_webhook_url(hook_url).count("***"), 2)

        wh_res = client.send_webhook_message("ops", "Alert from Roshi", dry_run=False)
        self.assertEqual(wh_res["status"], "sent")

        # Watch engine: rule triggers react + reply on incoming message, ignores outgoing
        watcher = ChatWatchEngine(client=client, vault=self.vault, policy=self.policy, state_dir=self.state_dir)
        watcher.reset_cursor(since="2026-06-01")
        watcher.add_rule(
            name="Urgent Bell",
            contains="urgent",
            actions=[
                {"type": "react", "emoji": "👀"},
                {"type": "reply", "message": "Heard you, {sender}!"},
            ],
        )
        run_res = watcher.run_once(sync_first=False, dry_run=False)
        self.assertEqual(run_res["triggered_count"], 2)

        # Scheduled outbox queue: schedule immediately due message & dispatch
        job = watcher.schedule_message(space="spaces/S1", text="Scheduled gong", delay_minutes=0)
        self.assertEqual(job["status"], "pending")
        out_res = watcher.process_outbox(dry_run=False)
        self.assertEqual(out_res["due_count"], 1)
        self.assertEqual(out_res["dispatched"][0]["status"], "sent")

    def test_6_mcp_server_registers_all_38_tools(self) -> None:
        from gchat_mcp import server

        tools = server.mcp._tool_manager.list_tools()
        names = {t.name for t in tools}
        self.assertEqual(len(names), 38)
        for expected in (
            "chat_doctor",
            "manage_config",
            "connect_account",
            "setup_oauth",
            "list_accounts",
            "manage_accounts",
            "manage_hosting",
            "open_dashboard",
            "open_account_setup",
            "list_spaces",
            "get_thread",
            "search_messages",
            "get_unread_digest",
            "extract_attachment",
            "download_voice_message",
            "sync_spaces",
            "import_takeout",
            "export_space",
            "resume_export",
            "send_message",
            "send_voice_message",
            "send_card_message",
            "manage_reaction",
            "manage_ignore_list",
            "manage_redaction_rules",
            "manage_watch_rules",
            "manage_scheduled_messages",
        ):
            self.assertIn(expected, names)

    def test_7_setup_oauth_client_and_downloads_autodetect(self) -> None:
        # 1) Guided status when nothing is configured yet
        guide = setup_oauth_client(self.store)
        self.assertEqual(guide["status"], "needs_oauth_client")
        self.assertIn("create_oauth_client", guide["console_urls"])

        # 2) Synthesize credentials.json directly from client_id + client_secret (zero secret leakage!)
        res = setup_oauth_client(
            self.store,
            client_id="1234567890-abcdef.apps.googleusercontent.com",
            client_secret="GOCSPX-top-secret-value-999",
            project_id="my-sangha-project",
        )
        self.assertEqual(res["status"], "oauth_client_ready")
        self.assertNotIn("GOCSPX-top-secret-value-999", json.dumps(res))
        self.assertTrue(self.store.shared_oauth_client_file.exists())
        saved = json.loads(self.store.shared_oauth_client_file.read_text(encoding="utf-8"))
        self.assertEqual(saved["installed"]["client_id"], "1234567890-abcdef.apps.googleusercontent.com")
        self.assertEqual(saved["installed"]["project_id"], "my-sangha-project")

        # 3) Auto-detect client_secret_*.json from Downloads directory
        dl_dir = self.root / "Downloads"
        dl_dir.mkdir()
        dl_file = dl_dir / "client_secret_999999.apps.googleusercontent.com.json"
        dl_file.write_text(
            json.dumps(
                {
                    "installed": {
                        "client_id": "999999-xyz.apps.googleusercontent.com",
                        "client_secret": "GOCSPX-from-downloads",
                        "project_id": "dl-project",
                        "token_uri": "https://oauth2.googleapis.com/token",
                    }
                }
            ),
            encoding="utf-8",
        )
        res_dl = setup_oauth_client(self.store, import_from_downloads=True, downloads_dir=dl_dir)
        self.assertEqual(res_dl["status"], "oauth_client_ready")
        self.assertEqual(res_dl["project_id"], "dl-project")
        self.assertNotIn("GOCSPX-from-downloads", json.dumps(res_dl))

    def test_8_account_labels_is_default_and_env_account_lookup(self) -> None:
        self.store.upsert_account(
            AccountProfile(alias="acct_work", mode="oauth", email="work@sangha.org", labels=["Work", "office"]),
            make_default=True,
        )
        self.store.upsert_account(
            AccountProfile(alias="acct_home", mode="web", email="personal@gmail.com"),
        )

        # Add & deduplicate labels case-insensitively
        updated = self.store.add_label("acct_home", "Personal")
        self.assertEqual(updated.labels, ["Personal"])
        self.assertFalse(updated.is_default)
        updated2 = self.store.add_label("personal@gmail.com", "personal")  # duplicate ignoring case
        self.assertEqual(updated2.labels, ["Personal"])
        updated3 = self.store.add_label("Personal", "Temple")
        self.assertEqual(updated3.labels, ["Personal", "Temple"])

        # Reload from disk to verify persistence in accounts.json + safe_dict fields
        reloaded = AccountStore(state_dir=self.state_dir)
        listed = {a.alias: a.safe_dict() for a in reloaded.list_accounts()}
        self.assertTrue(listed["acct_work"]["is_default"])
        self.assertFalse(listed["acct_home"]["is_default"])
        self.assertEqual(listed["acct_work"]["labels"], ["Work", "office"])
        self.assertEqual(listed["acct_home"]["labels"], ["Personal", "Temple"])

        # Case-insensitive lookup by alias, email, and label
        self.assertEqual(reloaded.get_account("ACCT_WORK").alias, "acct_work")
        self.assertEqual(reloaded.get_account("PERSONAL@GMAIL.COM").alias, "acct_home")
        self.assertEqual(reloaded.get_account("temple").alias, "acct_home")
        self.assertEqual(reloaded.get_account("OFFICE").alias, "acct_work")

        # AGY_ACCOUNT and ROSHI_ACCOUNT precedence over default
        os.environ["AGY_ACCOUNT"] = "temple"
        self.assertEqual(reloaded.get_account().alias, "acct_home")
        os.environ["ROSHI_ACCOUNT"] = "office"
        self.assertEqual(reloaded.get_account().alias, "acct_work")
        # Explicit argument still wins over env overrides
        self.assertEqual(reloaded.get_account("Personal").alias, "acct_home")

        os.environ.pop("ROSHI_ACCOUNT", None)
        os.environ.pop("AGY_ACCOUNT", None)

        # Remove label and confirm lookup no longer matches removed label
        after_rm = reloaded.remove_label("acct_home", "TEMPLE")
        self.assertEqual(after_rm.labels, ["Personal"])
        with self.assertRaises(LookupError):
            reloaded.get_account("temple")

    def test_9_env_token_and_webhook_fallbacks_and_secret_masking(self) -> None:
        dotenv_file = self.root / ".env"
        dotenv_file.write_text(
            "# Local secrets\n"
            'GCLI_ACCESS_TOKEN="ya29.dotenv-gcli-secret-token"\n'
            'export GCHAT_WEBHOOK_URL="https://chat.googleapis.com/v1/spaces/S9/messages?key=ENVKEY&token=ENVTOK"\n',
            encoding="utf-8",
        )
        os.environ["ROSHI_DOTENV_PATH"] = str(dotenv_file)

        # Fallback to ~/.env when no stored accounts exist
        self.assertEqual(get_env_access_token(), "ya29.dotenv-gcli-secret-token")
        self.assertIn("ENVKEY", get_env_webhook_url())
        prof = self.store.get_account()
        self.assertEqual(prof.alias, "env")
        self.assertEqual(prof.mode, "env")
        self.assertTrue(prof.safe_dict()["has_token"])
        self.assertEqual(get_valid_bearer_token(self.store, prof), "ya29.dotenv-gcli-secret-token")

        # os.environ GCHAT_ACCESS_TOKEN overrides ~/.env GCLI_ACCESS_TOKEN
        os.environ["GCHAT_ACCESS_TOKEN"] = "ya29.live-env-bearer-secret"
        self.assertEqual(get_env_access_token(), "ya29.live-env-bearer-secret")

        # Explicit account="env" works even when stored accounts exist
        self.store.upsert_account(AccountProfile(alias="work", mode="oauth", email="w@example.com"), make_default=True)
        self.assertEqual(self.store.get_account().alias, "work")
        env_prof = self.store.get_account("env")
        self.assertEqual(env_prof.mode, "env")

        # Mocked REST request works end-to-end with account="env"
        seen_auth: list[str] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            seen_auth.append(request.headers.get("Authorization", ""))
            return httpx.Response(200, json={"spaces": [{"name": "spaces/ENV1", "displayName": "Env Space"}]})

        client = GoogleChatClient(
            store=self.store,
            policy=self.policy,
            vault=self.vault,
            http_client_factory=lambda: httpx.Client(transport=httpx.MockTransport(_handler)),
        )
        listed = client.list_spaces(account="env")
        self.assertEqual(listed["count"], 1)
        self.assertEqual(seen_auth, ["Bearer ya29.live-env-bearer-secret"])

        # GCHAT_WEBHOOK_URL fallback + masking (never leak raw key/token)
        wh_name, wh_url = self.store.get_webhook_url("")
        self.assertEqual(wh_name, "env")
        self.assertIn("spaces/S9", wh_url)
        wh_preview = client.send_webhook_message("", "Hello via env webhook", dry_run=True)
        dumped_wh = json.dumps(wh_preview)
        self.assertNotIn("ENVKEY", dumped_wh)
        self.assertNotIn("ENVTOK", dumped_wh)
        self.assertIn("key=***", wh_preview["masked_url"])

        # env_sources summary NEVER leaks raw tokens or webhook secrets
        os.environ["AGY_ACCOUNT"] = "work"
        summary = get_env_sources_summary()
        self.assertEqual(
            summary,
            {
                "gchat_access_token_set": True,
                "gchat_webhook_url_set": True,
                "active_env_account": "work",
            },
        )
        dumped_summary = json.dumps(summary)
        self.assertNotIn("ya29.", dumped_summary)
        self.assertNotIn("ENVKEY", dumped_summary)
        self.assertNotIn("ENVTOK", dumped_summary)

    def test_10_write_antigravity_oauth_auth_json_and_setup_sync(self) -> None:
        creds_dict = {
            "installed": {
                "client_id": "55555555-chat.apps.googleusercontent.com",
                "client_secret": "GOCSPX-ultra-secret-oauth-val",
                "project_id": "roshi-chat-test",
                "auth_uri": "https://accounts.google.com/o/oauth2/v2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        }

        # 1) Skips cleanly when plugin dir does not exist
        missing_dir = self.root / "no_such_plugin_dir"
        skipped = write_antigravity_oauth_auth_json(creds_dict, plugin_dir=missing_dir)
        self.assertEqual(skipped["status"], "skipped")
        self.assertFalse((missing_dir / "auth.json").exists())

        # 2) Refuses to write inside the git repo root
        with self.assertRaises(ValueError):
            write_antigravity_oauth_auth_json(creds_dict, plugin_dir=REPO_ROOT)

        # 3) Writes valid Antigravity oauth2 auth.json when plugin dir exists, never echoes clientSecret
        plugin_dir = self.root / "plugins" / "roshi-google-chat-mcp"
        plugin_dir.mkdir(parents=True)
        synced = write_antigravity_oauth_auth_json(creds_dict, plugin_dir=plugin_dir)
        self.assertEqual(synced["status"], "synced")
        self.assertNotIn("GOCSPX-ultra-secret-oauth-val", json.dumps(synced))

        written = json.loads((plugin_dir / "auth.json").read_text(encoding="utf-8"))
        google = written["providers"]["google"]
        self.assertEqual(google["type"], "oauth2")
        self.assertEqual(google["domains"], ["chat.googleapis.com", "www.googleapis.com"])
        self.assertEqual(google["clis"], ["roshi-google-chat-mcp"])
        self.assertEqual(google["delivery"], "env")
        self.assertEqual(google["env"], {"GCHAT_ACCESS_TOKEN": "{access_token}"})
        self.assertEqual(
            google["identity"],
            {"url": "https://www.googleapis.com/oauth2/v2/userinfo", "jsonPath": "email"},
        )
        self.assertEqual(google["oauth2"]["authorizeUrl"], "https://accounts.google.com/o/oauth2/v2/auth")
        self.assertEqual(google["oauth2"]["tokenUrl"], "https://oauth2.googleapis.com/token")
        self.assertEqual(google["oauth2"]["clientId"], "55555555-chat.apps.googleusercontent.com")
        self.assertEqual(google["oauth2"]["clientSecret"], "GOCSPX-ultra-secret-oauth-val")
        self.assertIn("https://www.googleapis.com/auth/chat.messages", google["oauth2"]["scopes"])

        # 4) setup_oauth_client automatically syncs local Antigravity auth.json when plugin dir exists
        os.environ["ROSHI_ANTIGRAVITY_PLUGIN_DIR"] = str(plugin_dir)
        setup_res = setup_oauth_client(
            self.store,
            client_id="77777777-sync.apps.googleusercontent.com",
            client_secret="GOCSPX-auto-sync-secret",
            sync_antigravity_auth_json=True,
        )
        self.assertEqual(setup_res["antigravity_auth_json"]["status"], "synced")
        self.assertNotIn("GOCSPX-auto-sync-secret", json.dumps(setup_res))
        written2 = json.loads((plugin_dir / "auth.json").read_text(encoding="utf-8"))
        self.assertEqual(written2["providers"]["google"]["oauth2"]["clientId"], "77777777-sync.apps.googleusercontent.com")

    def test_11_manage_accounts_tool_and_cli_accounts_group(self) -> None:
        from unittest import mock

        from gchat_mcp import cli, server

        plugin_dir = self.root / "agy_plugin"
        plugin_dir.mkdir()
        os.environ["ROSHI_ANTIGRAVITY_PLUGIN_DIR"] = str(plugin_dir)
        os.environ["ROSHI_GCHAT_STATE_DIR"] = str(self.state_dir)
        os.environ["GCHAT_ACCESS_TOKEN"] = "ya29.masked-in-list-accounts"

        self.store.upsert_account(AccountProfile(alias="work", mode="oauth", email="work@example.com"), make_default=True)
        self.store.upsert_account(AccountProfile(alias="personal", mode="web", email="me@gmail.com"))
        setup_oauth_client(
            self.store,
            client_id="888888-mcp.apps.googleusercontent.com",
            client_secret="GOCSPX-never-echo-me",
            sync_antigravity_auth_json=False,
        )

        with mock.patch.object(server, "store", self.store):
            listed = server.list_accounts()
            self.assertEqual(listed["default_account"], "work")
            self.assertTrue(listed["env_sources"]["gchat_access_token_set"])
            self.assertNotIn("ya29.masked-in-list-accounts", json.dumps(listed))
            self.assertEqual(len(listed["accounts"]), 2)

            lbl_res = server.manage_accounts(action="add_label", account="personal", label="Home")
            self.assertEqual(lbl_res["status"], "label_added")
            self.assertEqual(lbl_res["account"]["labels"], ["Home"])

            def_res = server.manage_accounts(action="set_default", account="home")
            self.assertEqual(def_res["default_account"], "personal")
            self.assertTrue(def_res["account"]["is_default"])

            sync_res = server.manage_accounts(action="sync_antigravity_oauth")
            self.assertEqual(sync_res["status"], "synced")
            self.assertNotIn("GOCSPX-never-echo-me", json.dumps(sync_res))
            self.assertTrue((plugin_dir / "auth.json").exists())

            unlbl_res = server.manage_accounts(action="remove_label", account="personal", label="home")
            self.assertEqual(unlbl_res["account"]["labels"], [])

            rm_res = server.manage_accounts(action="remove", account="work")
            self.assertEqual(rm_res["removed"], "work")

            with self.assertRaises(ValueError):
                server.manage_accounts(action="bogus")

        # Exercise CLI `accounts` subcommand group cleanly against isolated ROSHI_GCHAT_STATE_DIR
        self.store.upsert_account(AccountProfile(alias="cli_acct", mode="web", email="cli@example.com"))
        for argv in (
            ["accounts", "list"],
            ["accounts", "label", "cli_acct", "ops"],
            ["accounts", "default", "ops"],
            ["accounts", "unlabel", "cli_acct", "ops"],
            ["accounts", "sync-antigravity-oauth", "--plugin-dir", str(plugin_dir)],
            ["accounts", "remove", "cli_acct"],
        ):
            buf = __import__("io").StringIO()
            with mock.patch("sys.stdout", buf):
                rc = cli.main(argv)
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertIsInstance(parsed, dict)
            self.assertNotIn("GOCSPX-never-echo-me", buf.getvalue())
            self.assertNotIn("ya29.masked-in-list-accounts", buf.getvalue())

    def test_12_host_agnostic_auth_and_version_consistency(self) -> None:
        # Per Roshi ecosystem auth standard, browser/session MCPs do NOT ship Antigravity's
        # plugin auth.json API-key card — auth lives in the MCP's own native /setup & dashboard UI.
        auth_file = REPO_ROOT / "auth.json"
        self.assertFalse(auth_file.exists())

        # Ensure zero real secrets in auth.oauth2.template.json
        tmpl_file = REPO_ROOT / "auth.oauth2.template.json"
        self.assertTrue(tmpl_file.exists())
        tmpl_raw = tmpl_file.read_text(encoding="utf-8")
        self.assertNotIn("GOCSPX-", tmpl_raw)
        tmpl = json.loads(tmpl_raw)
        g_oauth = tmpl["providers"]["google"]
        self.assertEqual(g_oauth["type"], "oauth2")
        self.assertEqual(g_oauth["domains"], ["chat.googleapis.com", "www.googleapis.com"])
        self.assertEqual(g_oauth["clis"], ["roshi-google-chat-mcp"])
        self.assertEqual(g_oauth["env"], {"GCHAT_ACCESS_TOKEN": "{access_token}"})
        self.assertEqual(
            g_oauth["identity"],
            {"url": "https://www.googleapis.com/oauth2/v2/userinfo", "jsonPath": "email"},
        )

        # Validate version consistency across manifests & package
        self.assertEqual(__version__, "0.3.12")
        self.assertIn(f'version = "{__version__}"', (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        for rel in (
            "plugin.json",
            "server.json",
            ".claude-plugin/plugin.json",
            ".codex-plugin/plugin.json",
        ):
            manifest = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
            self.assertEqual(manifest["version"], __version__, f"Version mismatch in {rel}")
        server_manifest = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(server_manifest["packages"][0]["version"], __version__)

    def test_13_encrypted_secret_vault_scoped_cookies_and_reachability_reauth(self) -> None:
        from gchat_mcp.auth import build_scoped_cookie_jar, notify_reauth_required
        from gchat_mcp.crypto import is_encrypted_envelope

        # 1) Token, cookies, and webhooks are encrypted at rest (zero plaintext secrets on disk)
        prof = self.store.upsert_account(
            AccountProfile(alias="enc_acct", mode="oauth", email="enc@example.com")
        )
        self.store.save_token(prof, {"access_token": "ya29.super-secret-oauth-tok", "expires_at": 9999999999})
        raw_tok_disk = Path(prof.token_file).read_text(encoding="utf-8")
        self.assertNotIn("ya29.super-secret-oauth-tok", raw_tok_disk)
        self.assertTrue(is_encrypted_envelope(json.loads(raw_tok_disk)))
        self.assertEqual(self.store.load_token(prof)["access_token"], "ya29.super-secret-oauth-tok")

        cookies_in = [
            {"name": "SAPISID", "value": "secret-sapisid-val", "domain": ".google.com", "path": "/"},
            {"name": "OSID", "value": "chat-osid-val", "domain": "chat.google.com", "path": "/"},
            {"name": "OSID", "value": "mail-osid-val", "domain": "mail.google.com", "path": "/chat"},
        ]
        self.store.save_cookies(prof, cookies_in)
        raw_ck_disk = Path(prof.cookies_file).read_text(encoding="utf-8")
        self.assertNotIn("secret-sapisid-val", raw_ck_disk)
        self.assertTrue(is_encrypted_envelope(json.loads(raw_ck_disk)))
        self.assertEqual(len(self.store.load_cookies_list(prof)), 3)

        # 2) Domain/path-scoped cookie jar never flattens or clobbers across subdomains
        jar = build_scoped_cookie_jar(self.store.load_cookies_list(prof))
        self.assertEqual(jar.get("OSID", domain="chat.google.com", path="/"), "chat-osid-val")
        self.assertEqual(jar.get("OSID", domain="mail.google.com", path="/chat"), "mail-osid-val")

        # 3) Webhooks are encrypted at rest and transparently readable
        self.store.add_webhook("ops_enc", "https://chat.googleapis.com/v1/spaces/X/messages?key=K9&token=T9")
        raw_wh_disk = self.store.webhooks_file.read_text(encoding="utf-8")
        self.assertNotIn("token=T9", raw_wh_disk)
        self.assertTrue(is_encrypted_envelope(json.loads(raw_wh_disk)))
        self.assertEqual(
            self.store.get_webhook_url("ops_enc")[1],
            "https://chat.googleapis.com/v1/spaces/X/messages?key=K9&token=T9",
        )

        # 4) Backward-compatible plaintext read still works seamlessly
        legacy_path = Path(prof.token_file)
        legacy_path.write_text(json.dumps({"access_token": "ya29.legacy-plain"}), encoding="utf-8")
        self.assertEqual(self.store.load_token(prof)["access_token"], "ya29.legacy-plain")

        # 5) Reachability-gated reauth skips alert cleanly when offline (no false popups on Wi-Fi drop)
        from unittest import mock as _mock

        with _mock.patch(
            "gchat_mcp.auth.probe_google_chat_reachability",
            return_value={"reachable": False, "error": "offline"},
        ):
            res = notify_reauth_required("enc_acct", reason="session_expired", check_reachability=True)
            self.assertFalse(res["notified"])
            self.assertEqual(res["skipped_reason"], "google_chat_unreachable")
            self.assertIn("https://roshi.chat.local/setup?reason=reauth&account=enc_acct", res["setup_url"])

    def test_twin_bridge_preferred_and_fallback(self) -> None:
        from unittest import mock as _mock
        from gchat_mcp.auth import browser_login_web_session

        fake_cookies = [
            {"name": "SAPISID", "value": "tb-sap", "domain": ".google.com", "path": "/", "secure": True, "httpOnly": False},
            {"name": "SID", "value": "tb-sid", "domain": ".google.com", "path": "/", "secure": True, "httpOnly": True},
        ]

        class _FakeResp:
            status_code = 200
            url = "https://chat.google.com/u/0/"
            text = "<html>jane@example.com</html>"

        class _FakeClient:
            def __init__(self, **kw):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def get(self, url):
                return _FakeResp()

        with _mock.patch(
            "gchat_mcp.auth.detect_installed_browsers",
            return_value=[{"id": "chrome", "name": "Google Chrome", "is_chromium": True, "supports_web_session": True, "playwright_channel": "chrome", "executable_path": None}],
        ), _mock.patch(
            "gchat_mcp.twin_bridge_client.ensure_twin_bridge_session",
            return_value={"session_id": "s1", "browser": "chrome", "profile_directory": "Profile 2", "profile_email": "jane@example.com"},
        ), _mock.patch(
            "gchat_mcp.twin_bridge_client.TwinBridgeClient.ping",
            return_value=True,
        ), _mock.patch(
            "gchat_mcp.twin_bridge_client.TwinBridgeClient.get_cookies",
            return_value=fake_cookies,
        ), _mock.patch(
            "gchat_mcp.auth.httpx.Client",
            _FakeClient,
        ):
            res = browser_login_web_session(self.store, alias="tb_chat", headless=False)
            self.assertEqual(res["auth_source"], "twin_bridge")
            self.assertEqual(res["account"]["email"], "jane@example.com")
            loaded = self.store.load_cookies_list(self.store.get_account("tb_chat"))
            self.assertEqual(loaded[0]["value"], "tb-sap")

    def test_14_web_reactions_scraping_vault_and_redaction(self) -> None:
        from unittest import mock as _mock
        from gchat_mcp.reactions_web import resolve_emoji_query

        # Shortcode and Unicode resolution
        q_thumb = resolve_emoji_query(":thumbsup:")
        self.assertEqual(q_thumb["emoji"], "👍")
        self.assertIn("thumbs up", q_thumb["search_terms"])
        q_check = resolve_emoji_query("✅")
        self.assertEqual(q_check["canonical"], "✅")
        self.assertIn("check mark", q_check["search_terms"])

        prof = self.store.upsert_account(
            AccountProfile(
                alias="web_roshi",
                mode="web",
                email="roshi@gmail.com",
                extra={"auth_source": "twin_bridge", "browser": "chrome"},
            ),
            make_default=True,
        )
        self.vault.upsert_space(
            prof.alias,
            {"space_id": "spaces/koT0BaAAAAE", "display_name": "Sangha Web", "space_type": "SPACE"},
            account_email=prof.email,
        )

        fake_page = _mock.MagicMock()
        fake_page.url = "https://chat.google.com/u/0/app/chat/koT0BaAAAAE"
        fake_page.evaluate.return_value = [
            {
                "message_id": "NAHtRXE0raQ",
                "thread_id": "t100",
                "sender_name": "Johanna",
                "text": "Deployment complete for roshi@example.com!",
                "create_time": "1781517600000",
                "reactions": [
                    {
                        "emoji": "👍",
                        "count": 1,
                        "reacted_by_me": False,
                        "aria_label": "👍 reaction. 1 other person reacted. Press Shift + Enter to view people who reacted.",
                        "senders": [],
                    },
                    {
                        "emoji": "✅",
                        "count": 2,
                        "reacted_by_me": True,
                        "aria_label": "✅ reaction. You and 1 other person reacted.",
                        "senders": [],
                    },
                ],
            }
        ]
        extracted = GoogleChatClient._extract_web_messages(
            fake_page, prof, "spaces/koT0BaAAAAE", "Sangha Web", limit=20
        )
        self.assertEqual(len(extracted), 1)
        self.assertEqual(extracted[0]["message_id"], "spaces/koT0BaAAAAE/messages/NAHtRXE0raQ")
        self.assertEqual(len(extracted[0]["reactions"]), 2)
        self.assertFalse(extracted[0]["reactions"][0]["reacted_by_me"])
        self.assertTrue(extracted[0]["reactions"][1]["reacted_by_me"])

        # Sync stores structured reactions and get_messages returns them cleanly
        client = GoogleChatClient(store=self.store, policy=self.policy, vault=self.vault, allow_daemon_proxy=False)
        with _mock.patch.object(client, "fetch_messages_live", return_value=extracted):
            synced = client.sync_space("spaces/koT0BaAAAAE", account=prof.alias, download_media=False)
            self.assertEqual(synced["added"], 1)

        got = self.vault.get_messages("spaces/koT0BaAAAAE", account=prof.alias)
        self.assertEqual(got["count"], 1)
        rx = got["messages"][0]["reactions"]
        self.assertEqual(rx[0]["emoji"], "👍")
        self.assertEqual(rx[0]["count"], 1)
        self.assertFalse(rx[0]["reacted_by_me"])
        self.assertEqual(rx[1]["emoji"], "✅")
        self.assertTrue(rx[1]["reacted_by_me"])

        # vault.get_message resolves both full ID and short ID
        by_short = self.vault.get_message("NAHtRXE0raQ", account=prof.alias)
        self.assertIsNotNone(by_short)
        self.assertEqual(by_short["message_id"], "spaces/koT0BaAAAAE/messages/NAHtRXE0raQ")

        # Policy redaction covers reaction aria_label cleanly
        self.policy.enable_redaction_preset("email")
        red_msg, _ = self.policy.redact_message(
            {
                **extracted[0],
                "reactions": [
                    {
                        "emoji": "👍",
                        "count": 1,
                        "reacted_by_me": False,
                        "aria_label": "👍 reaction. secret.user@example.com reacted.",
                        "senders": ["secret.user@example.com"],
                    }
                ],
            }
        )
        self.assertNotIn("secret.user@example.com", red_msg["reactions"][0]["aria_label"])
        self.assertNotIn("secret.user@example.com", red_msg["reactions"][0]["senders"][0])

    def test_15_web_manage_reaction_list_add_delete_and_vault_lookup(self) -> None:
        from unittest import mock as _mock
        from gchat_mcp import cli, server

        prof = self.store.upsert_account(
            AccountProfile(
                alias="web_kit",
                mode="web",
                email="kit@gmail.com",
                extra={"auth_source": "twin_bridge", "browser": "chrome"},
            ),
            make_default=True,
        )
        self.vault.upsert_space(
            prof.alias,
            {"space_id": "spaces/koT0BaAAAAE", "display_name": "TWiN Room", "space_type": "SPACE", "web_group_id": "space/koT0BaAAAAE"},
            account_email=prof.email,
        )
        # Seed a web_sent_* message (does NOT have a server data-message-id in DOM!)
        self.vault.upsert_message(
            prof.alias,
            {
                "space_id": "spaces/koT0BaAAAAE",
                "space_name": "TWiN Room",
                "message_id": "spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                "sender_name": "kit@gmail.com",
                "create_time": "2026-06-15T10:00:00Z",
                "create_time_ms": 1781517600000,
                "text": "Hello from Kit web send!",
                "reactions": [],
            },
            account_email=prof.email,
        )

        # Stateful fake DOM page simulating live reaction chips + emoji picker
        state: dict[str, Any] = {
            "chips": [
                {
                    "emoji": "👍",
                    "count": 1,
                    "reacted_by_me": False,
                    "aria_label": "👍 reaction. 1 other person reacted. Press Shift + Enter to view people who reacted.",
                    "senders": [],
                },
                {
                    "emoji": "🙏",
                    "count": 1,
                    "reacted_by_me": True,
                    "aria_label": "🙏 reaction. You reacted. Press Shift + Enter to view people who reacted.",
                    "senders": [],
                },
            ],
            "picker_open": False,
            "fail_picker": False,
            "last_match_opts": None,
        }

        class _FakeReactionPage:
            url = "https://chat.google.com/u/0/app/chat/koT0BaAAAAE"

            def wait_for_timeout(self, _ms: float) -> None:
                pass

            def locator(self, _sel: str) -> Any:
                loc = _mock.MagicMock()
                loc.first.count.return_value = 0
                return loc

            def evaluate(self, script: str, arg: Any = None) -> Any:
                s = str(script)
                if "location.href" in s and "document.querySelector" not in s:
                    return self.url
                if "Audio Recording Dialog" in s and "textbox" in s:
                    return False
                if "document.querySelector('[data-message-id]" in s and len(s) < 200:
                    return True
                if "__extractReactionChipsWithNodes" in s and "__findAddReactionBtn" in s and "pickerOpen" not in s:
                    # Distinguish list vs hover/add vs delete
                    if "status: 'not_reacted'" in s:
                        # _DELETE_REACTION_CHIP_JS
                        state["last_match_opts"] = dict(arg or {})
                        canon = str((arg or {}).get("canonical") or "")
                        for idx, c in enumerate(list(state["chips"])):
                            if c["reacted_by_me"] and (not canon or c["emoji"].replace("\ufe0f", "") == canon):
                                if c["count"] > 1:
                                    c["count"] -= 1
                                    c["reacted_by_me"] = False
                                else:
                                    state["chips"].pop(idx)
                                return {"found": True, "status": "clicked_chip", "matchedBy": "text_match", "emoji": c["emoji"]}
                        return {"found": True, "status": "not_reacted", "matchedBy": "text_match", "reactions": list(state["chips"])}

                    if "action: 'already_reacted'" in s:
                        # _HOVER_AND_OPEN_PICKER_JS
                        state["last_match_opts"] = dict(arg or {})
                        canon = str((arg or {}).get("canonical") or "")
                        for c in state["chips"]:
                            if canon and c["emoji"].replace("\ufe0f", "") == canon:
                                if c["reacted_by_me"]:
                                    return {"found": True, "action": "already_reacted", "matchedBy": "text_match", "emoji": c["emoji"], "reactions": list(state["chips"])}
                                c["count"] += 1
                                c["reacted_by_me"] = True
                                c["aria_label"] = f"{c['emoji']} reaction. You and 1 other person reacted."
                                return {"found": True, "action": "clicked_chip", "matchedBy": "text_match", "emoji": c["emoji"]}
                        return {"found": True, "action": "clicked_add_button", "matchedBy": "text_match", "coords": {"x": 100, "y": 200}}

                    # _LIST_MESSAGE_REACTIONS_JS
                    state["last_match_opts"] = dict(arg or {})
                    return {
                        "found": True,
                        "matchedBy": "text_match" if not str((arg or {}).get("short_id") or "").startswith("NAHt") else "message_id",
                        "domMessageId": "DOM_MSG_1",
                        "reactions": list(state["chips"]),
                    }

                if "findPickerRoot" in s:
                    if state["fail_picker"]:
                        return {"pickerOpen": False}
                    state["picker_open"] = True
                    query = str((arg or {}).get("search_query") or "")
                    if query:
                        return {"pickerOpen": True, "selected": False, "searched": True, "searchQuery": query}
                    canon = str((arg or {}).get("canonical") or "")
                    chosen = canon or "✅"
                    if not any(c["emoji"].replace("\ufe0f", "") == chosen for c in state["chips"]):
                        state["chips"].append(
                            {
                                "emoji": chosen,
                                "count": 1,
                                "reacted_by_me": True,
                                "aria_label": f"{chosen} reaction. You reacted.",
                                "senders": [],
                            }
                        )
                    return {"pickerOpen": True, "selected": True, "emoji": chosen, "coords": {"x": 220, "y": 320}}

                return None

        fake_page = _FakeReactionPage()
        fake_ctx = _mock.MagicMock()
        fake_ctx.cookies.return_value = [{"name": "SAPISID", "value": "web-sap", "domain": ".google.com", "path": "/"}]
        mock_bridge = _mock.MagicMock()
        mock_bridge.run_on_live_tab.side_effect = lambda _b, cb, **_kw: cb(fake_ctx, fake_page, "twin_bridge")

        client = GoogleChatClient(
            store=self.store,
            policy=self.policy,
            vault=self.vault,
            cdp_bridge=mock_bridge,
            allow_daemon_proxy=False,
        )

        with _mock.patch.object(server, "store", self.store), _mock.patch.object(
            server, "vault", self.vault
        ), _mock.patch.object(server, "client", client):
            # 1. Dry-run previews (add & delete by message_id + emoji)
            prev_add = server.manage_reaction(
                action="add",
                message_id="spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                emoji=":white_check_mark:",
                account=prof.alias,
                dry_run=True,
            )
            self.assertTrue(prev_add["dry_run"])
            self.assertEqual(prev_add["emoji"], "✅")
            self.assertEqual(mock_bridge.run_on_live_tab.call_count, 0)

            prev_del = server.manage_reaction(
                action="delete",
                message_id="spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                emoji="🙏",
                account=prof.alias,
                dry_run=True,
            )
            self.assertTrue(prev_del["dry_run"])
            self.assertEqual(prev_del["emoji"], "🙏")
            self.assertEqual(mock_bridge.run_on_live_tab.call_count, 0)

            # 2. List reactions on vaulted web_sent_* message -> resolves text_match from vault!
            listed = server.manage_reaction(
                action="list",
                message_id="spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                account=prof.alias,
            )
            self.assertEqual(listed["mode"], "web")
            self.assertEqual(listed["count"], 2)
            self.assertEqual(state["last_match_opts"]["text_match"], "Hello from Kit web send!")

            # 3. Add already-reacted emoji -> returns status='already_reacted'
            already = server.manage_reaction(
                action="add",
                message_id="spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                emoji="🙏",
                account=prof.alias,
                dry_run=False,
            )
            self.assertEqual(already["status"], "already_reacted")

            # 4. Add existing chip where reacted_by_me=False -> clicks chip directly (+1)
            plus_one = server.manage_reaction(
                action="add",
                message_id="spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                emoji="👍",
                account=prof.alias,
                dry_run=False,
            )
            self.assertEqual(plus_one["status"], "reacted")
            self.assertEqual(plus_one["method"], "chip_click")
            self.assertTrue(plus_one["reacted_by_me"])

            # 5. Add new emoji via picker (shortcode ':rocket:' -> '🚀')
            picked = server.manage_reaction(
                action="add",
                message_id="spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                emoji=":rocket:",
                account=prof.alias,
                dry_run=False,
            )
            self.assertEqual(picked["status"], "reacted")
            self.assertEqual(picked["method"], "emoji_picker")
            self.assertEqual(picked["emoji"], "🚀")

            # Vault was synced with updated reactions!
            vaulted_after_add = self.vault.get_message(
                "spaces/koT0BaAAAAE/messages/web_sent_1781517600000", account=prof.alias
            )
            self.assertTrue(any(r["emoji"] == "🚀" and r["reacted_by_me"] for r in vaulted_after_add["reactions"]))

            # 6. Delete reaction by message_id + emoji (no reaction_id required!)
            removed = server.manage_reaction(
                action="delete",
                message_id="spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                emoji="🙏",
                account=prof.alias,
                dry_run=False,
            )
            self.assertEqual(removed["status"], "reaction_removed")
            self.assertFalse(removed["reacted_by_me"])

            # Deleting again when already removed is cleanly idempotent ('not_reacted')
            removed_again = server.manage_reaction(
                action="delete",
                message_id="spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                emoji="🙏",
                account=prof.alias,
                dry_run=False,
            )
            self.assertEqual(removed_again["status"], "not_reacted")

            # 7. Graceful RuntimeError when emoji picker fails to open
            state["fail_picker"] = True
            err_res = server.manage_reaction(
                action="add",
                message_id="spaces/koT0BaAAAAE/messages/web_sent_1781517600000",
                emoji="🔥",
                account=prof.alias,
                dry_run=False,
            )
            self.assertEqual(err_res["status"], "error")
            self.assertEqual(err_res["error_type"], "RuntimeError")
            self.assertIn("emoji picker", err_res["error"].lower())

        # 8. Argument validation & CLI parser parity
        with self.assertRaises(ValueError):
            server.manage_reaction(action="delete", account=prof.alias)
        parser = cli.build_parser()
        args_rx = parser.parse_args(["react", "delete", "--message-id", "spaces/S1/messages/m1", "--emoji", "👍", "--dry-run"])
        self.assertEqual(args_rx.cmd, "react")
        self.assertEqual(args_rx.rx_cmd, "delete")
        self.assertEqual(args_rx.emoji, "👍")
        self.assertTrue(args_rx.dry_run)

    def test_sync_space_updates_last_synced_at_and_get_messages_freshness(self) -> None:
        from unittest import mock
        from gchat_mcp import server

        prof = AccountProfile(
            alias="web_fresh",
            mode="web",
            email="agent@example.com",
            authuser=0,
            profile_dir=str(self.root / "web_fresh_prof"),
        )
        self.store.upsert_account(prof, make_default=True)
        self.vault.upsert_space(
            prof.alias,
            {"space_id": "spaces/SYNCTEST1", "display_name": "Freshness Room", "space_type": "DIRECT_MESSAGE"},
            account_email=prof.email,
        )
        # Backdate spaces.last_synced_at to 1 hour ago so cache is stale
        stale_iso = "2025-01-01T00:00:00Z"
        self.vault.touch_space_synced(prof.alias, "spaces/SYNCTEST1", synced_at=stale_iso)
        sp_before = self.vault.resolve_space("spaces/SYNCTEST1", account=prof.alias)
        self.assertEqual(sp_before["last_synced_at"], stale_iso)
        self.assertGreater(self.vault.space_sync_age_seconds(sp_before), 3600)

        client = GoogleChatClient(store=self.store, policy=self.policy, vault=self.vault)
        fake_msg = {
            "account": prof.alias,
            "account_email": prof.email,
            "space_id": "spaces/SYNCTEST1",
            "space_name": "Freshness Room",
            "message_id": "spaces/SYNCTEST1/messages/m_fresh_1",
            "thread_id": "t1",
            "sender_id": "u1",
            "sender_name": "Partner",
            "sender_email": "partner@example.com",
            "sender_type": "HUMAN",
            "is_outgoing": False,
            "create_time": "2026-12-21T02:30:00Z",
            "create_time_ms": 1797820200000,
            "last_update_time": "",
            "text": "Fresh sync test message",
            "formatted_text": "Fresh sync test message",
            "mentions": [],
            "reactions": [],
            "attachments": [],
            "cards": [],
        }

        sync_calls = 0

        def _fake_fetch(_profile, _space_id, _space_name, *, limit=50):
            nonlocal sync_calls
            sync_calls += 1
            return [fake_msg]

        with (
            mock.patch.object(server, "vault", self.vault),
            mock.patch.object(server, "client", client),
            mock.patch.object(client, "_web_fetch_messages", side_effect=_fake_fetch),
        ):
            # 1. source='vault' stays instant offline, exposes stale_seconds + stale_warning
            v_res = server.get_messages(space="spaces/SYNCTEST1", account=prof.alias, source="vault", max_age_seconds=300)
            self.assertEqual(sync_calls, 0)
            self.assertEqual(v_res["source"], "vault_cache")
            self.assertFalse(v_res["cache"]["fresh"])
            self.assertIn("stale_warning", v_res)

            # 2. source='auto' detects stale cache (>300s), triggers sync_space, and advances spaces.last_synced_at!
            a_res = server.get_messages(space="spaces/SYNCTEST1", account=prof.alias, source="auto", max_age_seconds=300)
            self.assertEqual(sync_calls, 1)
            self.assertEqual(a_res["source"], "auto_refreshed")
            self.assertTrue(a_res["cache"]["fresh"])
            self.assertEqual(a_res["count"], 1)
            self.assertNotEqual(a_res["last_synced_at"], stale_iso)

            # 3. Immediate second source='auto' hits fresh vault cache without re-syncing
            a_res2 = server.get_messages(space="spaces/SYNCTEST1", account=prof.alias, source="auto", max_age_seconds=300)
            self.assertEqual(sync_calls, 1)
            self.assertEqual(a_res2["source"], "vault_cache")
            self.assertTrue(a_res2["cache"]["fresh"])

        # 4. If auto-refresh fails transiently on stale cache, fall back cleanly with stale_warning & sync_error
        self.vault.touch_space_synced(prof.alias, "spaces/SYNCTEST1", synced_at=stale_iso)
        with (
            mock.patch.object(server, "vault", self.vault),
            mock.patch.object(server, "client", client),
            mock.patch.object(client, "sync_space", side_effect=RuntimeError("bridge busy")),
        ):
            fb = server.get_messages(space="spaces/SYNCTEST1", account=prof.alias, source="auto", max_age_seconds=60)
            self.assertEqual(fb["source"], "vault_stale_fallback")
            self.assertIn("bridge busy", fb["sync_error"])
            self.assertIn("stale_warning", fb)
            self.assertEqual(fb["count"], 1)

    def test_navigate_web_space_falls_back_when_spa_click_does_not_switch_url(self) -> None:
        from unittest import mock

        prof = AccountProfile(
            alias="web_nav",
            mode="web",
            email="agent@example.com",
            authuser=0,
            profile_dir=str(self.root / "web_nav_prof"),
        )
        client = GoogleChatClient(store=self.store, policy=self.policy, vault=self.vault)

        class _FakePage:
            def __init__(self) -> None:
                self.url = "https://chat.google.com/u/0/app/chat/OLDROOM111"
                self.goto_calls: list[str] = []

            def evaluate(self, _js: str, _arg=None):
                return self.url

            def wait_for_timeout(self, _ms: int) -> None:
                return None

            def goto(self, target: str, **_kwargs) -> None:
                self.goto_calls.append(target)
                self.url = target

            def is_responsive(self, timeout: float = 4.0) -> bool:
                return True

        fake_page = _FakePage()
        with (
            mock.patch.object(client, "_spa_click_space", return_value=True),
            mock.patch.object(client, "_has_unsaved_chat_state", return_value=False),
        ):
            client._navigate_web_space(fake_page, prof, "spaces/NEWROOM222")
        self.assertEqual(len(fake_page.goto_calls), 1)
        self.assertIn("NEWROOM222", fake_page.goto_calls[0])


if __name__ == "__main__":
    unittest.main()
