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

from gchat_mcp.auth import AccountProfile, AccountStore, mask_webhook_url, setup_oauth_client
from gchat_mcp.client import GoogleChatClient, build_card_v2
from gchat_mcp.exporter import export_space, resume_export
from gchat_mcp.policy import PolicyLockedError, PrivacyPolicy
from gchat_mcp.vault import ChatVault
from gchat_mcp.watcher import ChatWatchEngine


class TestRoshiGoogleChatMCP(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.vault_dir = self.root / "vault"
        self.export_dir = self.root / "exports"

        self.policy = PrivacyPolicy(path=self.state_dir / "privacy_policy.json")
        self.store = AccountStore(state_dir=self.state_dir)
        self.vault = ChatVault(vault_dir=self.vault_dir, policy=self.policy)

    def tearDown(self) -> None:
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

    def test_6_mcp_server_registers_all_31_tools(self) -> None:
        from gchat_mcp import server

        tools = server.mcp._tool_manager.list_tools()
        names = {t.name for t in tools}
        self.assertEqual(len(names), 31)
        for expected in (
            "chat_doctor",
            "connect_account",
            "setup_oauth",
            "list_spaces",
            "get_thread",
            "search_messages",
            "get_unread_digest",
            "sync_spaces",
            "import_takeout",
            "export_space",
            "resume_export",
            "send_message",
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


if __name__ == "__main__":
    unittest.main()
