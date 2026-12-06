---
name: roshi-google-chat-mcp
description: Read, search, thread, sync, export, redact, watch, schedule, react, and send across Google Chat (Workspace REST API v1, zero-GCP Web Session, and Incoming Webhooks) with a SHA-256 SQLite FTS5 vault and lockable privacy policy. Use when the user asks to connect, read, search, digest, export, watch, schedule, react, or send Google Chat messages.
---

# Roshi's Google Chat MCP

The **Buddha of Automated Communication** for **Google Chat** — connects Antigravity (and Claude Code, OpenAI Codex, Claude Desktop, Cursor, or standalone CLI) across both personal `@gmail.com` and Google Workspace accounts via **Official REST API v1**, **zero-GCP persistent Web Sessions**, and **Incoming Webhooks**, backed by a crash-safe **SHA-256 SQLite FTS5 vault (`~/RoshiGoogleChat/`)**.

## 1. Connect Accounts & Verify Readiness

- **Diagnostics**: Call `chat_doctor()` to inspect browser availability, local credential encryption backend (Windows DPAPI `win32-dpapi-v1` / PBKDF2-HMAC-SHA256), connected accounts, `env_sources`, webhooks, vault stats, privacy lock state, and watcher status.
- **Native Single-Window Account Setup (`open_account_setup`)**: Call `open_account_setup(account=..., reason=...)` (or open `https://roshi.chat.local/setup`) to launch the host-agnostic single-window Account Access Setup UI in the user's real desktop (works identically across Antigravity, Hermes, Codex, Claude Code, VS Code, and CLI — no Antigravity `auth.json` API-key card).
- **Encrypted Storage & On-Demand Re-Auth**: Tokens, cookies (domain/path-scoped), and webhook URLs are encrypted at rest in `~/.roshi-google-chat-mcp/` (`win32-dpapi-v1` on Windows, PBKDF2-HMAC-SHA256 on POSIX). Because Google sessions are long-lived, re-auth is **on-demand and reachability-gated** (no aggressive background polling; only notifies Agent Board `gchat.auth.reauth_required` if `chat.google.com` is online and silent refresh fails).
- **Unified multi-account management (`list_accounts`, `manage_accounts`, `ROSHI_ACCOUNT`/`AGY_ACCOUNT`)**:
  - `list_accounts()` returns connected accounts (with `labels` and `is_default`) plus safe `env_sources` flags (`gchat_access_token_set`, `gchat_webhook_url_set`, `active_env_account`, never raw secrets).
  - `manage_accounts(action="list"|"set_default"|"add_label"|"remove_label"|"remove"|"sync_antigravity_oauth", account=..., label=...)` manages labels (`work`, `personal`, etc.), defaults, removal, and local Antigravity OAuth `auth.json` sync.
  - Any tool accepting `account` resolves by **alias, email, or label** (case-insensitive). When omitted, `ROSHI_ACCOUNT` or `AGY_ACCOUNT` overrides the stored default.
  - Optional env fallbacks (from `os.environ` or `~/.env`): `GCHAT_ACCESS_TOKEN` / `GCLI_ACCESS_TOKEN` (used automatically when no stored account exists or when `account="env"`), and `GCHAT_WEBHOOK_URL` (default webhook fallback).
  - Standalone CLI parity (for Hermes, open-source agents, and shell scripts): `roshi-gchat-cli accounts list|default|label|unlabel|remove|sync-antigravity-oauth`.
- **Connect an account (`connect_account` & `setup_oauth`)**:
  - `mode="web"` *(zero GCP setup — works on personal Gmail & Workspace)*: Launches an isolated Chrome/Edge profile at `~/.roshi-google-chat-mcp/accounts/<alias>/browser_profile` on `chat.google.com/u/{authuser}/`.
  - `mode="oauth"` *(full official REST API v1 for Google Workspace)*:
    - If the user doesn't have a saved `oauth_client.json` yet, call `setup_oauth(open_console=True, enable_api_with_gcloud=True)` to enable `chat.googleapis.com` and open Google Cloud Console's Desktop OAuth creation page — then call `setup_oauth(import_from_downloads=True, connect_immediately=True)` (or pass `client_id` + `client_secret`) to write `~/.roshi-google-chat-mcp/oauth_client.json` and automatically sync `~/.gemini/config/plugins/roshi-google-chat-mcp/auth.json` (`0600` on POSIX, never inside git) so Antigravity's native multi-account OAuth tab lights up!
    - Once saved, `connect_account(mode="oauth", alias="work2")` reuses the shared OAuth client automatically across unlimited Workspace accounts.
  - `mode="service_account"` *(Chat App / delegated Workspace service account)*: Signs RS256 JWTs with `credentials_path` and optional `subject` email.
- **Incoming Webhooks**: Register named space webhooks via `manage_webhooks(action="add", name="ops-alerts", url=...)` for instant zero-OAuth notifications.

## 2. Read, Thread, Search & Unread Digests

- **List spaces & DMs**: `list_spaces(account=..., source="auto"|"vault"|"live", search=..., space_type=...)` and `get_space(space=...)` / `get_space(find_dm_user="person@domain.com")`.
- **Direct FTS5 + regex search**: `search_messages(query, account=..., space=..., thread_id=..., sender=..., since=..., until=..., has_media=..., mentions_me=..., regex=..., context_messages=2, limit=50)`.
  - Inclusive `until` (`YYYY-MM-DD` includes through `23:59:59.999` local time) and anti-oracle post-redaction filtering.
- **Read a space or thread**: `get_messages(space, ...)` and `get_thread(space, thread_id)` (chronological thread view with reactions & edit history).
- **Calm cross-account digest**: `get_unread_digest(since="24h", sync_first=False)` summarizes unread spaces, `@mentions`, and any remotely deleted messages preserved by the vault.
- **Extract one attachment**: `extract_attachment(message_id, attachment_index=0)` saves a single file with SHA-256 digest for direct inspection.

## 3. Sync, Google Takeout Import & Resumable Exports

- **Incremental vault sync**: `sync_spaces(space=..., account=..., all_accounts=False, download_media=True)` caches spaces, messages, and SHA-256 media in `~/RoshiGoogleChat/vault.db`.
  - **Non-destructive edit & deletion shield**: Edits preserve `original_text` + `edit_history`; remote deletions never erase vaulted copies (they stamp `deleted_remotely_at`).
- **Import Google Takeout**: `import_takeout(takeout_dir, account="takeout")` ingests Google Takeout Google Chat folders (`messages.json` + media) into the exact same searchable vault.
- **Crash-safe export & resume**:
  - `export_space(space, output_dir=..., since=..., until=..., formats=["json","markdown","html"])` writes atomic `.part` media files, `messages.json`, threaded `chat.md`, searchable `index.html`, and `manifest.json` (default `~/GoogleChatExports/`).
  - `resume_export(output_dir, expand_until_to_now=False)` cleans leftover `.part` files, repairs deleted/corrupt media, backfills attachments, and adds new messages.

## 4. Sending, Interactive Cards v2, Reactions & Scheduled Outbox

- **Safeguarded sends (`dry_run=True` default)**:
  - `send_message(space, text, thread_name=..., thread_key=..., attachments=[...], dry_run=True)`
  - `send_card_message(title, space=...|webhook=..., subtitle=..., body_text=..., key_values=[...], buttons=[...], dry_run=True)`
  - `send_webhook_message(webhook, text, thread_key=..., dry_run=True)`
  - `manage_message(action="update"|"delete", message_id=..., new_text=..., dry_run=True)`
  - Always confirm exact destination, text/card, and attachments with the user before setting `dry_run=False`.
- **Reactions**: `manage_reaction(action="list"|"add"|"delete", message_id=..., emoji="✅")`.
- **Scheduled Outbox Queue**: `manage_scheduled_messages(action="schedule"|"list"|"cancel"|"process", space=..., text=..., send_at=...|delay_minutes=...)`.

## 5. Lockable Privacy Policy & Declarative Watch Automation

- **Privacy policy (`~/.roshi-google-chat-mcp/privacy_policy.json`)**:
  - `get_privacy_policy()`, `manage_ignore_list(action="add"|"remove"|"set_block_send", category="accounts"|"spaces"|"threads"|"senders"|"keywords"|"regexes", value=...)`, `manage_redaction_rules(...)`, `test_redaction(sample_text)`.
  - CLI-only lock: `.\gchat-tool.ps1 policy lock` prevents MCP tools from weakening rules.
- **Watch & trigger rules**:
  - `manage_watch_rules(action="add"|"list"|"toggle"|"delete", name=..., event_types=["message_added","message_edited","message_deleted","mention_received"], actions=[{"type":"reply"|"react"|"sync"|"export"|"webhook"|"antigravity_task"|"command", ...}])`.
  - `manage_chat_watcher(action="start"|"stop"|"status"|"run_once"|"check_new"|"reset_cursor", poll_interval_seconds=15.0)`.

## 6. Local-Only / Intranet (LAN) Hosting & Sanctuary Dashboard (`https://roshi.chat.local/`)

- Defaults strictly to `local_only` (`127.0.0.1`) while continuing to run over `stdio` MCP by default.
- **MCP Tool**: `manage_hosting(action="status"|"enable_intranet"|"disable_intranet"|"start"|"stop"|"rotate_token", require_auth=True)`.
- **Sanctuary Dashboard & Control API**: `https://roshi.chat.local/` (`GET/POST /api/v1/hosting`, `GET /api/v1/health`) with automatic Bearer token enforcement (`rsh_...`, masked previews only) on non-loopback requests, local-only token reveal, and exposure sync with `https://roshi.servers.local/`.
- **CLI & Optional Streamable HTTP MCP**: `roshi-gchat-cli hosting status|start|stop|enable-intranet|disable-intranet|rotate-token|serve` (add `--mcp-http` or use `serve-mcp-http` to expose `/mcp` for remote LAN MCP clients).

<!-- ROSHI-ECOSYSTEM-INTEGRATION -->
<!-- ROSHI-AGENT-BOARD-HERMES-V2 -->
## Roshi / TWiN Ecosystem & Hostname (`https://roshi.chat.local`)

- Canonical local hostname: `https://roshi.chat.local` (prefers `roshi-server-manager-mcp` at `https://roshi.servers.local` when installed; degrades cleanly standalone if declined).
- Inter-agent / inter-project / cross-machine communication: prefers `roshi-agent-board-mcp` (`https://roshi.board.local`, plus Git-backed sync boards).
- First-class support across **Hermes**, **OpenClaw**, **goose**, **Cline**, **Continue**, **VS Code / GitHub Copilot**, **Antigravity**, **Codex**, and **Claude Code**.
- Preferred sibling Roshi MCPs: `roshi-server-manager-mcp` (`https://roshi.servers.local`), `roshi-speech-mcp` (`https://roshi.speech.local`), `roshi-agent-board-mcp` (`https://roshi.board.local`).
