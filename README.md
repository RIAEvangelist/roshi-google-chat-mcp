<!-- mcp-name: io.github.RIAEvangelist/roshi-google-chat-mcp -->

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-google-chat-mcp/">
    <img src="assets/roshi-google-chat-mcp-header.png" alt="Roshi's Google Chat MCP — The Buddha of Automated Communication" width="100%">
  </a>
</p>

<h1 align="center">Roshi's Google Chat MCP</h1>

<p align="center">
  <strong>The Buddha of Automated Communication for Google Chat.</strong><br>
  Stillness in the noise: read, thread, search, sync, redact, export, watch, schedule, react, and speak across every Google Chat space from any AI.
</p>

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-google-chat-mcp/"><strong>Documentation Site</strong></a> &middot;
  <a href="https://riaevangelist.github.io/roshi-google-chat-mcp/workflows.html"><strong>Sangha Watch Workflows</strong></a> &middot;
  <a href="https://riaevangelist.github.io/roshi-google-chat-mcp/tools.html"><strong>32 MCP Tools Reference</strong></a> &middot;
  <a href="https://github.com/RIAEvangelist/roshi-google-chat-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.3.12-00897B" alt="Version 0.3.12">
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-12d9c4?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/MCP-2.x%20stdio%20%2B%20HTTP-12d9c4" alt="MCP 2.x stdio + HTTP">
  <img src="https://img.shields.io/badge/Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20VS%20Code-plugin-00897B" alt="Multi-AI Plugin">
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-3A76F0" alt="Cross-platform">
  <img src="https://img.shields.io/badge/license-MIT-F5A623" alt="MIT License">
</p>

<p align="center">
  <strong>Directories &amp; Registries:</strong>
  <a href="https://pypi.org/project/roshi-google-chat-mcp/">PyPI</a> &nbsp;&middot;&nbsp;
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-google-chat-mcp">Official MCP Registry</a> &nbsp;&middot;&nbsp;
  <a href="https://github.com/RIAEvangelist/roshi-google-chat-mcp/releases"><strong>GitHub Releases</strong></a> &middot;
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-google-chat-mcp"><strong>Glama Directory</strong></a>
</p>

<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-google-chat-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-google-chat-mcp/badge" alt="Roshi's Google Chat MCP on Glama" />
  </a>
</p>

> **100% Local-First Software:** Installed and run locally on **your own machine, device, or private server** — never a cloud SaaS. All data, vaults, and credentials remain on hardware you control (defaults to `local_only`; optional Bearer-authenticated Intranet/LAN hosting is opt-in).

---

## Roshi Teaching the Sangha: Why Automated Communication Needs Stillness

> *"When a monastery receives a hundred bells at once, wisdom is not ringing louder—it is knowing which bell to answer, which vow to keep silent, and which record to preserve untouched."*

**Roshi's Google Chat MCP** (`roshi-google-chat-mcp`) brings the proven local-first architecture of **[Roshi's Signal MCP](https://github.com/RIAEvangelist/roshi-signal-mcp)** and **[Roshi's Recorder MCP](https://github.com/RIAEvangelist/roshi-recorder-mcp)** to **Google Chat**—and expands it into a serene, disciplined **Buddha of Automated Communication** across both **personal `@gmail.com`** and **Google Workspace** accounts:

- **Three Ways to Connect (Zero Friction to Enterprise)**:
  1. **`oauth` (Official Google Chat REST API v1)**: Full Workspace access—spaces, DMs, threads, members, reactions, binary media upload/download, interactive Cards v2, and read state—with automatic PKCE OAuth 2.0 refresh.
  2. **`web` (Zero-GCP Persistent Chrome/Edge Session)**: Works on **personal `@gmail.com` AND Workspace** accounts with zero Google Cloud Console setup, including full live DOM emoji reaction reading/toggling (`manage_reaction`), native clickable `@mention` chips (write plain `@Name` / `@Display Name` / `@all`, never `@[Name]` brackets), native inline voice messages, and an isolated/live browser profile at `~/.roshi-google-chat-mcp/accounts/<alias>/browser_profile`.
  3. **`service_account` & Incoming Webhooks**: Chat App / Workspace delegated service accounts (RS256 JWT) plus a private named registry of **Incoming Webhooks** for zero-OAuth space announcements and alerts.
- **Unified Multi-Account Management, Labels & Antigravity `auth.json`**:
  - Tag accounts with human-friendly **labels** (`work`, `personal`, `temple`) via `manage_accounts` or `roshi-gchat-cli accounts label <acct> <label>` and resolve accounts by alias, email, or label (case-insensitive).
  - Switch the active account per-command or per-host via `ROSHI_ACCOUNT` or Antigravity's `AGY_ACCOUNT` — plus optional `GCHAT_ACCESS_TOKEN` / `GCLI_ACCESS_TOKEN` (`account="env"`) and `GCHAT_WEBHOOK_URL` fallbacks (from env or `~/.env`) for Hermes, open-source stacks, CI, and Antigravity's `auth.json`.
  - Ships a zero-secret [`auth.json`](./auth.json) (optional `google_chat_token` & `google_chat_webhook`) and [`auth.oauth2.template.json`](./auth.oauth2.template.json); running `setup_oauth` automatically syncs your local GCP Desktop OAuth JSON into `~/.gemini/config/plugins/roshi-google-chat-mcp/auth.json` (`0600` on POSIX, never inside git) to light up Antigravity's native multi-account OAuth Accounts tab.
- **SHA-256 SQLite FTS5 Vault + Non-Destructive Edit & Delete Shield**:
  - Syncs spaces, threads, members, and SHA-256 hashed attachments into `~/RoshiGoogleChat/vault.db` (plus full **Google Takeout** import!).
  - If a message is **edited** or **deleted remotely** in Google Chat, the vault never destroys the original—it preserves `original_text`, appends `edit_history`, stamps `deleted_remotely_at`, and can fire a watch alert.
- **Tamper-Resistant Privacy Policy & Anti-Oracle Search**:
  - Strict ignore lists (`accounts`, `spaces`, `threads`, `senders`, `keywords`, `regexes`) and Luhn-validated PII/secret redaction (`ssn`, `credit_card`, `email`, `phone`, `secrets`, `bank_account`, `ipv4`, custom terms/regexes) locked via CLI (`.\gchat-tool.ps1 policy lock`).
  - Search queries are re-verified post-redaction so searching for a redacted secret can never act as an oracle.
- **Declarative Sangha Automation + Scheduled Outbox**:
  - Watch for `message_added`, `message_edited`, `message_deleted`, or `mention_received` -> automatically `reply` in-thread, `react` with emoji, `sync`, `export`, forward to a `webhook`, launch an `antigravity_task`, or run any `command` (such as Codex) with redacted `GCHAT_*` env vars.
  - Queue future/delayed messages in a local **Scheduled Outbox**, send rich **Interactive Cards v2**, and read a calm cross-account **Unread & `@mentions` Digest** in one call.

---

## Install in Seconds

### Google Antigravity (one command)

```bash
agy plugin install RIAEvangelist/roshi-google-chat-mcp
```

Installs **all 32 MCP tools**, the **`roshi-google-chat-mcp` skill**, zero-secret **`auth.json`**, and **bundled safety rules**, bootstrapping an isolated Python environment automatically on first launch via [`bootstrap_mcp.py`](./bootstrap_mcp.py).

### Windows / macOS / Linux (local clone)

```powershell
# Windows (PowerShell)
git clone https://github.com/RIAEvangelist/roshi-google-chat-mcp.git
cd roshi-google-chat-mcp
.\setup.ps1 -InstallPlugin
```

```bash
# macOS / Linux
git clone https://github.com/RIAEvangelist/roshi-google-chat-mcp.git
cd roshi-google-chat-mcp
./setup.sh --install-plugin
```

---

## Works with Every Major AI Client

| AI Client / Environment | Integration | Setup |
| --- | --- | --- |
| **Google Antigravity** (App, CLI, IDE) | Native Plugin (MCP + Skill + Rules) | `agy plugin install RIAEvangelist/roshi-google-chat-mcp` |
| **Claude Code & Claude Desktop** | Native Plugin (`.claude-plugin/`) or `uvx` | `claude mcp add roshi-google-chat-mcp -- uvx roshi-google-chat-mcp` |
| **OpenAI Codex** (CLI & App) | Native Plugin (`.codex-plugin/`) or `uvx` | Add `[mcp_servers.roshi-google-chat-mcp]` to `~/.codex/config.toml` |
| **Cursor / Windsurf / Zed / Gemini CLI** | Standard MCP 2.x stdio server | `command: "uvx"`, `args: ["roshi-google-chat-mcp"]` |
| **Docker / Glama** | Containerized MCP stdio image | `docker build -t roshi-google-chat-mcp .` |
| **Standalone CLI (No AI required)** | PowerShell / Python CLI | `.\gchat-tool.ps1 <cmd>` or `roshi-gchat-cli <cmd>` |

---

## MCP Tool Surface (32 Tools)

| Category | Tools |
| --- | --- |
| **Diagnostics, Auth & Webhooks** | `chat_doctor`, `connect_account`, `setup_oauth`, `list_accounts`, `manage_accounts`, `manage_webhooks` |
| **Spaces, Members & Read State** | `list_spaces`, `get_space`, `list_members`, `create_space`, `manage_read_state` |
| **Read, Thread, Search & Digest** | `get_messages`, `get_thread`, `search_messages`, `get_unread_digest`, `extract_attachment`, `download_voice_message` |
| **Vault Sync, Takeout & Export** | `sync_spaces`, `import_takeout`, `export_space`, `resume_export` |
| **Send, Voice, Cards v2 & React** | `send_message`, `send_voice_message`, `send_card_message`, `send_webhook_message`, `manage_message`, `manage_reaction` |
| **Lockable Privacy Policy** | `get_privacy_policy`, `manage_ignore_list`, `manage_redaction_rules`, `test_redaction` |
| **Watch Triggers & Outbox** | `manage_watch_rules`, `manage_chat_watcher`, `manage_scheduled_messages` |

---

## Standalone CLI Quick Reference

```powershell
# Diagnostics & connect accounts
.\gchat-tool.ps1 doctor
.\gchat-tool.ps1 auth login --alias personal --mode web
.\gchat-tool.ps1 auth setup-oauth --enable-gcloud --open-console
.\gchat-tool.ps1 auth setup-oauth --from-downloads --connect --alias work

# Multi-account labels, defaults & Antigravity OAuth auth.json sync (works in Hermes, open-source shells & CI)
.\gchat-tool.ps1 accounts list
.\gchat-tool.ps1 accounts label work primary
.\gchat-tool.ps1 accounts default primary
.\gchat-tool.ps1 accounts unlabel work primary
.\gchat-tool.ps1 accounts sync-antigravity-oauth
# Or select an account per-command via ROSHI_ACCOUNT / AGY_ACCOUNT (or GCHAT_ACCESS_TOKEN for env mode)

# Sync, search with ±2 context, digest, and export
.\gchat-tool.ps1 sync --all
.\gchat-tool.ps1 import-takeout "C:\Takeout\Google Chat" --account archive
.\gchat-tool.ps1 search "release checklist" --since 2026-06-01 --until 2026-06-30 --context 2
.\gchat-tool.ps1 digest --since 24h
.\gchat-tool.ps1 export "Engineering" --output "$HOME\GoogleChatExports\Engineering"
.\gchat-tool.ps1 resume-export "$HOME\GoogleChatExports\Engineering" --expand-until-to-now

# Safeguarded sends, native voice messages, webhooks, privacy lock & watcher daemon
.\gchat-tool.ps1 send "Engineering" "Calm waters ahead." --dry-run
.\gchat-tool.ps1 react list --message-id "spaces/AAA/messages/m1"
.\gchat-tool.ps1 react add "✅" --message-id "spaces/AAA/messages/m1" --dry-run
.\gchat-tool.ps1 send-voice "Engineering" --text "Quick status update from local speech." --voice-profile default --dry-run
.\gchat-tool.ps1 download-voice "Engineering" --index -1 --output "$HOME\GoogleChatExports\voice.mp3"
.\gchat-tool.ps1 webhook add ops "https://chat.googleapis.com/v1/spaces/.../messages?key=...&token=..."
.\gchat-tool.ps1 policy ignore-add spaces "Attorney*"
.\gchat-tool.ps1 policy preset-on ssn
.\gchat-tool.ps1 policy lock
.\gchat-tool.ps1 watch daemon --interval 15
```

---

## Security & Trust Boundary

- **Zero credential leakage**: OAuth tokens, service-account keys, browser cookies, and Incoming Webhook tokens stay private inside `~/.roshi-google-chat-mcp/` (`0600` on POSIX) and are never returned in tool outputs.
- **Safeguarded mutations**: `send_message`, `send_voice_message`, `send_card_message`, `send_webhook_message`, `create_space`, and `manage_message` default to `dry_run=True`.
- **Tamper-resistant CLI lock**: `.\gchat-tool.ps1 policy lock` prevents AI agents from removing ignore entries or weakening redaction presets until unlocked from your terminal.
- **Non-destructive chain-of-custody**: Local vaults (`~/RoshiGoogleChat/`) and exports (`~/GoogleChatExports/`) live outside repositories and never erase prior versions when messages are edited or deleted remotely.

## Verification

```powershell
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](./LICENSE).

<!-- ROSHI-ECOSYSTEM-INTEGRATION -->
<!-- ROSHI-AGENT-BOARD-HERMES-V2 -->
## Roshi & TWiN Local MCP Ecosystem (`https://roshi.chat.local`)

- **First-Class Open-Source & Local AI Support:** Works out of the box with **Hermes**, **OpenClaw**, **goose**, **Cline**, **Continue**, **VS Code / GitHub Copilot**, **Ollama / local open-source stacks**, **Antigravity**, **Codex**, and **Claude Code** via standard `stdio` MCP (`bootstrap_mcp.py`) with zero vendor lock-in.
- **Canonical Local Hostname:** `https://roshi.chat.local` (`roshi.chat.local`)
- **Server Manager Preference (`roshi-server-manager-mcp`):** Automatically detects and registers with `https://roshi.servers.local` whenever installed, and proceeds gracefully standalone if you opt not to install it.
- **Agent Board Preference (`roshi-agent-board-mcp`):** Prefers `https://roshi.board.local` (plus optional Git-backed sync boards) for all inter-task, inter-project, inter-agent, inter-system, and cross-machine/team communication, notifications, handoffs, and resource locks.
- **Preferred Sibling Roshi MCPs:** `roshi-server-manager-mcp` (`https://roshi.servers.local`), `roshi-speech-mcp` (`https://roshi.speech.local`), `roshi-agent-board-mcp` (`https://roshi.board.local`)

### Multi-Host Install (Hermes · VS Code / GitHub Copilot · OpenClaw · goose · Antigravity · Codex · Claude Code)

- **Nous Research Hermes Agent** (`config.yaml`):
  ```yaml
  mcp_servers:
    roshi-google-chat-mcp:
      command: python
      args: ["bootstrap_mcp.py"]
  ```
- **VS Code / GitHub Copilot** (`.vscode/mcp.json` included in this repo):
  ```json
  {
    "servers": {
      "roshi-google-chat-mcp": {
        "type": "stdio",
        "command": "python",
        "args": ["bootstrap_mcp.py"]
      }
    }
  }
  ```
- **Official MCP Registry / GitHub MCP Registry / PyPI:** `io.github.RIAEvangelist/roshi-google-chat-mcp` (`pip install roshi-google-chat-mcp`)

### Local-Only / Intranet (LAN) Hosting & Sanctuary Status Dashboard (`https://roshi.chat.local/`)

- **Local-Only by Default:** Runs over `stdio` MCP by default with hosting locked strictly to `local_only` (`127.0.0.1`).
- **Sanctuary Status & Hosting Dashboard:** Visit `https://roshi.chat.local/` (or manage from [Roshi Server Manager](https://roshi.servers.local/)) to view safe account/privacy/vault readiness, toggle **Local Only / Intranet (LAN)** access, reveal/rotate the Bearer token (`rsh_...`, local loopback reveal only), and view multi-device connect instructions.
- **MCP Tool:** `manage_hosting(action="status"|"enable_intranet"|"disable_intranet"|"start"|"stop"|"rotate_token", require_auth=True)`
- **CLI Commands:**
  ```bash
  roshi-gchat-cli hosting status
  roshi-gchat-cli hosting start
  roshi-gchat-cli hosting enable-intranet
  roshi-gchat-cli hosting disable-intranet
  roshi-gchat-cli hosting rotate-token
  roshi-gchat-cli hosting serve --mcp-http   # optional Streamable HTTP MCP (/mcp) for LAN clients
  ```
- **Security:** Enabling `intranet` mode auto-generates a `rsh_...` Bearer token stored privately in `~/.roshi-google-chat-mcp/hosting.json` (`0600` on POSIX), requires `Authorization: Bearer <token>` on all non-loopback `/api/v1/hosting` requests, never leaks raw tokens in status outputs, and syncs exposure with `https://roshi.servers.local/`.

---

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

Both the documentation site ([`site/app.js`](site/app.js)) and the Sanctuary Status / Intranet sign-in UI ([`gchat_mcp/hosting.py`](gchat_mcp/hosting.py), [`gchat_mcp/lan_share.py`](gchat_mcp/lan_share.py)) support standards-based accessibility and browser locale detection:

- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible status announcements/labels, and keyboard focus flows.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `zh-Hans`, `hi`, `ar` (RTL `dir="rtl"`), `pt`, `fr`, `ja`, `ko`, and `de`.

---

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Google Chat MCP** is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first AI & litigation transparency ecosystem:

- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) · **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) · **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) · **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Documentation Site:** [https://riaevangelist.github.io/roshi-google-chat-mcp/](https://riaevangelist.github.io/roshi-google-chat-mcp/)

## License

MIT © 2026 RIAEvangelist (Roshi) — see [LICENSE](LICENSE). Commercial storefront & ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
