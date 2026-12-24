"""Standalone cross-platform CLI for Roshi's Google Chat MCP (no AI client required).

Examples:
    roshi-gchat-cli doctor
    roshi-gchat-cli auth login --alias personal --mode web
    roshi-gchat-cli auth login --alias work --mode oauth --credentials path/to/credentials.json
    roshi-gchat-cli spaces
    roshi-gchat-cli sync --all
    roshi-gchat-cli search "deployment" --context 2
    roshi-gchat-cli export "Engineering" --output ~/GoogleChatExports/Engineering
    roshi-gchat-cli resume-export ~/GoogleChatExports/Engineering --expand-until-to-now
    roshi-gchat-cli digest --since 24h
    roshi-gchat-cli send "Engineering" "Calm waters ahead." --dry-run
    roshi-gchat-cli policy lock
    roshi-gchat-cli watch daemon --interval 15
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from .auth import (
    AccountStore,
    browser_login_web_session,
    connect_service_account,
    detect_installed_browsers,
    get_env_sources_summary,
    get_preferred_browser,
    oauth_login_loopback,
    open_remote_debugging_setup,
    resolve_browser_choice,
    resolve_oauth_client_file,
    set_preferred_browser,
    setup_oauth_client,
    write_antigravity_oauth_auth_json,
)
from .client import GoogleChatClient
from .config_store import ConfigError, ConfigStore
from .desktop_app import install_local_desktop_app, open_dashboard_window
from .exporter import export_space, resume_export
from .hosting import DEFAULT_MCP_HTTP_PORT, DEFAULT_PORT, get_hosting_manager
from .policy import PrivacyPolicy
from .server import chat_doctor, mcp
from .vault import ChatVault
from .watcher import ChatWatchEngine


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="roshi-gchat-cli",
        description="Roshi's Google Chat MCP — Standalone CLI (The Buddha of Automated Communication)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Inspect environment, accounts, vault, privacy lock, and watcher")

    # auth
    p_auth = sub.add_parser("auth", help="Manage Google Chat accounts")
    auth_sub = p_auth.add_subparsers(dest="auth_cmd", required=True)
    p_login = auth_sub.add_parser("login", help="Connect a Google Chat account")
    p_login.add_argument("--alias", default=None)
    p_login.add_argument("--mode", choices=["web", "oauth", "service_account"], default="web")
    p_login.add_argument("--authuser", type=int, default=0)
    p_login.add_argument("--credentials", default=None, help="OAuth or Service Account JSON path")
    p_login.add_argument("--subject", default="", help="Delegated Workspace email for service_account")
    p_login.add_argument("--headless", action="store_true")
    p_login.add_argument("--default", action="store_true", dest="make_default")
    p_login.add_argument("--browser", default=None, help="System browser choice (chrome, msedge, brave, firefox, system, or path)")
    p_login.add_argument("--live-browser", action="store_true", help="Require live running browser profile (auto-opens remote debugging page if not enabled)")
    auth_sub.add_parser("list", help="List connected accounts")
    auth_sub.add_parser("browsers", help="List installed system browsers and active default")
    p_sb = auth_sub.add_parser("set-browser", help="Set default sign-in browser (e.g. chrome, msedge, brave, auto)")
    p_sb.add_argument("browser")
    p_elb = auth_sub.add_parser("enable-live-browser", help="Open the browser's remote debugging page so live signed-in profiles work with 0 password entry")
    p_elb.add_argument("--browser", default=None, help="Target Chromium browser (chrome, msedge, brave, etc.)")
    p_rm = auth_sub.add_parser("remove", help="Remove an account profile")
    p_rm.add_argument("account")
    p_so = auth_sub.add_parser("setup-oauth", help="Create/import reusable Google Chat OAuth credentials.json")
    p_so.add_argument("--credentials", default=None, help="Existing Google OAuth JSON path to save")
    p_so.add_argument("--client-id", default=None)
    p_so.add_argument("--client-secret", default=None)
    p_so.add_argument("--project", default="", help="GCP project ID")
    p_so.add_argument("--from-downloads", action="store_true", help="Auto-detect client_secret_*.json in ~/Downloads")
    p_so.add_argument("--enable-gcloud", action="store_true", help="Enable chat.googleapis.com via gcloud CLI")
    p_so.add_argument("--open-console", action="store_true", help="Open Cloud Console OAuth creation pages")
    p_so.add_argument("--connect", action="store_true", help="Immediately launch OAuth login after saving")
    p_so.add_argument("--alias", default=None)
    p_so.add_argument("--default", action="store_true", dest="make_default")
    p_so.add_argument("--browser", default=None, help="System browser choice for Cloud Console / OAuth sign-in")
    p_so.add_argument("--no-sync-antigravity", action="store_true", help="Do not sync local Antigravity plugin auth.json")

    # accounts (unified multi-account & label management)
    p_acct = sub.add_parser("accounts", help="Manage multi-account profiles, labels, defaults, and Antigravity auth.json")
    acct_sub = p_acct.add_subparsers(dest="acct_cmd", required=True)
    acct_sub.add_parser("list", help="List connected accounts, labels, defaults, and env source flags")
    p_adef = acct_sub.add_parser("default", help="Set default Google Chat account (by alias, email, or label)")
    p_adef.add_argument("account")
    p_albl = acct_sub.add_parser("label", help="Add a human-friendly label to an account")
    p_albl.add_argument("account")
    p_albl.add_argument("label")
    p_aulbl = acct_sub.add_parser("unlabel", help="Remove a label from an account")
    p_aulbl.add_argument("account")
    p_aulbl.add_argument("label")
    p_arm = acct_sub.add_parser("remove", help="Remove an account profile")
    p_arm.add_argument("account")
    p_async = acct_sub.add_parser(
        "sync-antigravity-oauth",
        help="Sync saved GCP Desktop OAuth client into local Antigravity plugin auth.json",
    )
    p_async.add_argument("--credentials", default=None, help="Optional OAuth client JSON path (defaults to saved shared client)")
    p_async.add_argument("--plugin-dir", default=None, help="Optional Antigravity plugin directory override")

    # spaces
    p_sp = sub.add_parser("spaces", help="List Google Chat spaces & DMs")
    p_sp.add_argument("--account", default=None)
    p_sp.add_argument("--source", choices=["auto", "vault", "live"], default="auto")
    p_sp.add_argument("--search", default=None)
    p_sp.add_argument("--type", dest="space_type", default=None)
    p_sp.add_argument("--limit", type=int, default=100)

    # sync
    p_sync = sub.add_parser("sync", help="Sync Google Chat spaces into local SHA-256 FTS5 vault")
    p_sync.add_argument("--space", default=None)
    p_sync.add_argument("--account", default=None)
    p_sync.add_argument("--all", action="store_true", dest="all_accounts")
    p_sync.add_argument("--max-messages", type=int, default=None)
    p_sync.add_argument("--no-media", action="store_true")

    # import-takeout
    p_tk = sub.add_parser("import-takeout", help="Import a Google Takeout Google Chat folder into the vault")
    p_tk.add_argument("takeout_dir")
    p_tk.add_argument("--account", default="takeout")
    p_tk.add_argument("--email", default="")
    p_tk.add_argument("--no-media", action="store_true")

    # search
    p_s = sub.add_parser("search", help="Search vaulted messages with FTS5/regex & ±N context")
    p_s.add_argument("query", nargs="?", default="")
    p_s.add_argument("--account", default=None)
    p_s.add_argument("--space", default=None)
    p_s.add_argument("--sender", default=None)
    p_s.add_argument("--since", default=None)
    p_s.add_argument("--until", default=None)
    p_s.add_argument("--has-media", action="store_true")
    p_s.add_argument("--mentions-me", action="store_true")
    p_s.add_argument("--regex", action="store_true")
    p_s.add_argument("--context", type=int, default=0)
    p_s.add_argument("--limit", type=int, default=50)

    # digest
    p_dg = sub.add_parser("digest", help="Get unread & @mentions digest across accounts")
    p_dg.add_argument("--account", default=None)
    p_dg.add_argument("--since", default="24h")
    p_dg.add_argument("--sync", action="store_true")

    # export & resume-export
    p_ex = sub.add_parser("export", help="Export a space to JSON, Markdown, and searchable HTML")
    p_ex.add_argument("space")
    p_ex.add_argument("--account", default=None)
    p_ex.add_argument("--output", default=None)
    p_ex.add_argument("--since", default=None)
    p_ex.add_argument("--until", default=None)
    p_ex.add_argument("--media-only", action="store_true")
    p_ex.add_argument("--no-media", action="store_true")

    p_re = sub.add_parser("resume-export", help="Resume/repair an existing export folder")
    p_re.add_argument("output_dir")
    p_re.add_argument("--expand-until-to-now", action="store_true")

    # send
    p_send = sub.add_parser("send", help="Send a Google Chat message (supports --dry-run and --voice)")
    p_send.add_argument("space")
    p_send.add_argument("text")
    p_send.add_argument("--account", default=None)
    p_send.add_argument("--thread", default=None)
    p_send.add_argument("--thread-key", default=None)
    p_send.add_argument("--attach", action="append", default=[])
    p_send.add_argument("--voice", action="store_true", help="Send as a native inline voice message")
    p_send.add_argument("--voice-profile", default=None, help="Optional Roshi Speech voice profile for --voice")
    p_send.add_argument("--dry-run", action="store_true")

    # send-voice
    p_sv = sub.add_parser("send-voice", help="Send a native inline Google Chat voice message (from --audio or --text TTS)")
    p_sv.add_argument("space")
    p_sv.add_argument("--audio", dest="audio_path", default=None, help="Local audio file (.mp3/.wav/.m4a/.ogg)")
    p_sv.add_argument("--text", default=None, help="Spoken text to synthesize via Roshi Speech MCP")
    p_sv.add_argument("--voice-profile", default=None, help="Optional Roshi Speech voice profile name")
    p_sv.add_argument("--account", default=None)
    p_sv.add_argument("--dry-run", action="store_true")

    # download-voice
    p_dv = sub.add_parser("download-voice", help="Silently capture & download an untranscribed Google Chat voice message")
    p_dv.add_argument("space")
    p_dv.add_argument("--index", dest="play_index", type=int, default=-1, help="Play button index (default -1 = latest)")
    p_dv.add_argument("--output", default=None, help="Optional destination file or directory path")
    p_dv.add_argument("--account", default=None)
    p_dv.add_argument("--message-id", default=None)

    # react
    p_rx = sub.add_parser("react", help="List, add, or delete emoji reactions (REST & Web modes)")
    rx_sub = p_rx.add_subparsers(dest="rx_cmd", required=True)
    p_rxl = rx_sub.add_parser("list", help="List reactions on a message")
    p_rxl.add_argument("--message-id", default="")
    p_rxl.add_argument("--space", default=None)
    p_rxl.add_argument("--text-match", default="")
    p_rxl.add_argument("--account", default=None)
    p_rxa = rx_sub.add_parser("add", help="Add an emoji reaction to a message")
    p_rxa.add_argument("emoji")
    p_rxa.add_argument("--message-id", default="")
    p_rxa.add_argument("--space", default=None)
    p_rxa.add_argument("--text-match", default="")
    p_rxa.add_argument("--account", default=None)
    p_rxa.add_argument("--dry-run", action="store_true")
    p_rxd = rx_sub.add_parser("delete", help="Remove your emoji reaction from a message")
    p_rxd.add_argument("--reaction-id", default="")
    p_rxd.add_argument("--message-id", default="")
    p_rxd.add_argument("--emoji", default="")
    p_rxd.add_argument("--space", default=None)
    p_rxd.add_argument("--text-match", default="")
    p_rxd.add_argument("--account", default=None)
    p_rxd.add_argument("--dry-run", action="store_true")

    # webhook
    p_wh = sub.add_parser("webhook", help="Manage and send via Incoming Webhooks")
    wh_sub = p_wh.add_subparsers(dest="wh_cmd", required=True)
    wh_sub.add_parser("list")
    p_wha = wh_sub.add_parser("add")
    p_wha.add_argument("name")
    p_wha.add_argument("url")
    p_wha.add_argument("--description", default="")
    p_whr = wh_sub.add_parser("remove")
    p_whr.add_argument("name")
    p_whs = wh_sub.add_parser("send")
    p_whs.add_argument("name")
    p_whs.add_argument("text")
    p_whs.add_argument("--thread-key", default=None)
    p_whs.add_argument("--dry-run", action="store_true")

    # policy (including CLI-only lock/unlock)
    p_pol = sub.add_parser("policy", help="Inspect, lock/unlock, or edit privacy policy")
    pol_sub = p_pol.add_subparsers(dest="pol_cmd", required=True)
    pol_sub.add_parser("show")
    pol_sub.add_parser("lock", help="Lock policy so MCP tools cannot weaken protections")
    pol_sub.add_parser("unlock", help="Unlock policy from CLI")
    p_iga = pol_sub.add_parser("ignore-add")
    p_iga.add_argument("category", choices=["accounts", "spaces", "threads", "senders", "keywords", "regexes"])
    p_iga.add_argument("value")
    p_igr = pol_sub.add_parser("ignore-remove")
    p_igr.add_argument("category", choices=["accounts", "spaces", "threads", "senders", "keywords", "regexes"])
    p_igr.add_argument("value")
    p_pon = pol_sub.add_parser("preset-on")
    p_pon.add_argument("preset")
    p_poff = pol_sub.add_parser("preset-off")
    p_poff.add_argument("preset")
    p_term = pol_sub.add_parser("redact-term")
    p_term.add_argument("term")
    p_term.add_argument("--replacement", default="[REDACTED]")
    p_term.add_argument("--whole-word", action="store_true")

    # config (schema-versioned layered runtime settings)
    p_cfg = sub.add_parser("config", help="Inspect or update schema-versioned runtime settings (zero secrets)")
    cfg_sub = p_cfg.add_subparsers(dest="cfg_cmd", required=True)
    p_cshow = cfg_sub.add_parser("show", help="Show effective settings and source layer (default/workspace/account/env)")
    p_cshow.add_argument("--account", default=None, help="Optional account alias to inspect account-scoped overrides")
    p_cset = cfg_sub.add_parser("set", help="Set a typed setting (pass null to reset/inherit from parent layer)")
    p_cset.add_argument("key", help="Setting key (e.g. allow_focus_steal, allow_cdp_fallback, sync_max_messages)")
    p_cset.add_argument("value", help="JSON value (true, false, null, 250, chrome)")
    p_cset.add_argument("--account", default=None, help="Optional account alias for per-account override")
    p_creset = cfg_sub.add_parser("reset", help="Clear an override so the key inherits from its parent layer")
    p_creset.add_argument("key", help="Setting key to reset")
    p_creset.add_argument("--account", default=None, help="Optional account alias override to reset")

    # watch
    p_w = sub.add_parser("watch", help="Run watch rules, fast sidebar unread-first probes, or scheduled outbox")
    w_sub = p_w.add_subparsers(dest="w_cmd", required=True)
    w_sub.add_parser("list")
    p_wp = w_sub.add_parser("probe", help="Run fast sidebar unread-first + hot-space delta probe (Emissary-compatible JSON)")
    p_wp.add_argument("--account", default=None)
    p_wp.add_argument("--hot-space", action="append", dest="hot_spaces", default=[])
    p_wp.add_argument("--all", action="store_true", dest="force_all", help="Sweep all spaces even if dormant with no unread signal")
    p_wp.add_argument("--always-sync-hot", action="store_true", help="Always extract/sync hot spaces even if tail hash is unchanged")
    p_wp.add_argument("--download-media", action="store_true")
    p_wp.add_argument("--advance-cursor", action="store_true")
    p_wo = w_sub.add_parser("run-once")
    p_wo.add_argument("--account", default=None)
    p_wo.add_argument("--dry-run", action="store_true")
    p_wo.add_argument("--no-sync", action="store_true")
    p_wo.add_argument("--fast-probe", action="store_true")
    p_wo.add_argument("--hot-space", action="append", dest="hot_spaces", default=[])
    p_wd = w_sub.add_parser("daemon")
    p_wd.add_argument("--interval", type=float, default=15.0)
    p_wd.add_argument("--account", default=None)
    p_wd.add_argument("--fast-probe", action="store_true")
    p_wd.add_argument("--hot-space", action="append", dest="hot_spaces", default=[])

    # hosting (Local-Only / Intranet LAN Sanctuary Dashboard & Streamable HTTP MCP)
    p_host = sub.add_parser("hosting", help="Manage Local-Only / Intranet (LAN) hosting, Sanctuary Dashboard, and Streamable HTTP MCP")
    h_sub = p_host.add_subparsers(dest="h_cmd", required=True)
    h_sub.add_parser("status", help="Show safe hosting status (masked token preview only)")
    p_hstart = h_sub.add_parser("start", help="Start the Sanctuary Status & Hosting Dashboard server")
    p_hstart.add_argument("--port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hstart.add_argument("--foreground", action="store_true", help="Run in foreground instead of detached background")
    h_sub.add_parser("stop", help="Stop the Sanctuary Status & Hosting Dashboard server")
    p_hen = h_sub.add_parser("enable-intranet", help="Enable opt-in Intranet (LAN) access with Bearer token auth")
    p_hen.add_argument("--no-auth", action="store_true", help="Disable Bearer auth (not recommended)")
    p_hen.add_argument("--port", type=int, default=None, help=f"Optional port override (default {DEFAULT_PORT})")
    h_sub.add_parser("disable-intranet", help="Switch back to strictly local_only (127.0.0.1)")
    h_sub.add_parser("rotate-token", help="Rotate the Intranet Bearer token (rsh_...)")
    p_hserve = h_sub.add_parser("serve", help="Run the Sanctuary Dashboard (or Streamable HTTP MCP with --mcp-http) in foreground")
    p_hserve.add_argument("--port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hserve.add_argument("--mcp-http", action="store_true", help="Also run MCP over Streamable HTTP for remote LAN clients")
    p_hserve.add_argument("--mcp-port", type=int, default=None, help=f"Streamable HTTP MCP port (default {DEFAULT_MCP_HTTP_PORT})")
    p_hserve.add_argument("--mcp-path", default="/mcp", help="Streamable HTTP MCP mount path (default /mcp)")
    p_hmcp = h_sub.add_parser("serve-mcp-http", help="Run MCP server over Streamable HTTP transport")
    p_hmcp.add_argument("--port", type=int, default=None, help=f"Streamable HTTP MCP port (default {DEFAULT_MCP_HTTP_PORT})")
    p_hmcp.add_argument("--dashboard-port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hmcp.add_argument("--path", default="/mcp", help="Streamable HTTP MCP mount path (default /mcp)")
    p_hmcp.add_argument("--no-dashboard", action="store_true", help="Do not start companion Sanctuary Dashboard")
    p_hopen = h_sub.add_parser("open-dashboard", help="Start the Sanctuary Dashboard if needed and open it as a native desktop app window")
    p_hopen.add_argument("--port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hopen.add_argument("--browser", default=None, help="Chromium browser choice (chrome, msedge, brave, etc.)")
    p_hopen.add_argument("--no-prefer-installed", action="store_true", help="Open chromeless Chrome/Edge --app window instead of installed PWA/shortcut")
    p_hinst = h_sub.add_parser("install-app", help="Install Roshi's Google Chat as a native local desktop app shortcut")
    p_hinst.add_argument("--port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_hinst.add_argument("--browser", default=None, help="Chromium browser choice for desktop shortcut")
    p_hinst.add_argument("--no-desktop-shortcut", action="store_true", help="Skip creating a Desktop shortcut")

    p_smcp = sub.add_parser("serve-mcp-http", help="Run MCP server over Streamable HTTP transport (alias for hosting serve-mcp-http)")
    p_smcp.add_argument("--port", type=int, default=None, help=f"Streamable HTTP MCP port (default {DEFAULT_MCP_HTTP_PORT})")
    p_smcp.add_argument("--dashboard-port", type=int, default=None, help=f"Dashboard port (default {DEFAULT_PORT})")
    p_smcp.add_argument("--path", default="/mcp", help="Streamable HTTP MCP mount path (default /mcp)")
    p_smcp.add_argument("--no-dashboard", action="store_true", help="Do not start companion Sanctuary Dashboard")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    policy = PrivacyPolicy()
    store = AccountStore()
    vault = ChatVault(policy=policy)
    client = GoogleChatClient(store=store, policy=policy, vault=vault)
    watcher = ChatWatchEngine(client=client, vault=vault, policy=policy)

    if args.cmd == "doctor":
        _print_json(chat_doctor())
        return 0

    if args.cmd == "auth":
        if args.auth_cmd == "list":
            _print_json(
                {
                    "default_account": store.get_default_alias(),
                    "accounts": [a.safe_dict() for a in store.list_accounts()],
                    "env_sources": get_env_sources_summary(),
                }
            )
            return 0
        if args.auth_cmd == "browsers":
            _print_json(
                {
                    "preferred_browser": get_preferred_browser(store.state_dir),
                    "effective_browser": resolve_browser_choice(None, state_dir=store.state_dir, require_chromium=False),
                    "browsers": detect_installed_browsers(),
                }
            )
            return 0
        if args.auth_cmd == "set-browser":
            _print_json(set_preferred_browser(args.browser, state_dir=store.state_dir))
            return 0
        if args.auth_cmd == "enable-live-browser":
            _print_json(open_remote_debugging_setup(args.browser, state_dir=store.state_dir))
            return 0
        if args.auth_cmd == "remove":
            _print_json(store.remove_account(args.account))
            return 0
        if args.auth_cmd == "setup-oauth":
            _print_json(
                setup_oauth_client(
                    store,
                    credentials_path=args.credentials,
                    client_id=args.client_id,
                    client_secret=args.client_secret,
                    project_id=args.project,
                    import_from_downloads=args.from_downloads,
                    enable_api_with_gcloud=args.enable_gcloud,
                    gcp_project=args.project or None,
                    open_console=args.open_console,
                    connect_immediately=args.connect,
                    alias=args.alias,
                    make_default=args.make_default,
                    sync_antigravity_auth_json=not args.no_sync_antigravity,
                    browser=args.browser,
                )
            )
            return 0
        if args.auth_cmd == "login":
            if args.browser and args.browser.strip().lower() != "auto":
                set_preferred_browser(args.browser, state_dir=store.state_dir)
            if args.mode == "web":
                _print_json(
                    browser_login_web_session(
                        store,
                        alias=args.alias,
                        authuser=args.authuser,
                        headless=args.headless,
                        make_default=args.make_default,
                        browser=args.browser,
                        use_live_browser=True if args.live_browser else None,
                    )
                )
            elif args.mode == "oauth":
                _print_json(
                    oauth_login_loopback(
                        store,
                        credentials_path=args.credentials,
                        alias=args.alias,
                        make_default=args.make_default,
                        browser=args.browser,
                    )
                )
            elif args.mode == "service_account":
                if not args.credentials:
                    parser.error("--credentials is required for --mode service_account")
                _print_json(
                    connect_service_account(
                        store,
                        service_account_path=args.credentials,
                        alias=args.alias,
                        subject=args.subject,
                        make_default=args.make_default,
                    )
                )
            return 0

    if args.cmd == "accounts":
        if args.acct_cmd == "list":
            _print_json(
                {
                    "default_account": store.get_default_alias(),
                    "accounts": [a.safe_dict() for a in store.list_accounts()],
                    "env_sources": get_env_sources_summary(),
                }
            )
            return 0
        if args.acct_cmd == "default":
            prof = store.set_default_account(args.account)
            _print_json({"status": "default_updated", "default_account": prof.alias, "account": prof.safe_dict()})
            return 0
        if args.acct_cmd == "label":
            prof = store.add_label(args.account, args.label)
            _print_json({"status": "label_added", "account": prof.safe_dict()})
            return 0
        if args.acct_cmd == "unlabel":
            prof = store.remove_label(args.account, args.label)
            _print_json({"status": "label_removed", "account": prof.safe_dict()})
            return 0
        if args.acct_cmd == "remove":
            _print_json({"status": "removed", **store.remove_account(args.account)})
            return 0
        if args.acct_cmd == "sync-antigravity-oauth":
            cred_path = resolve_oauth_client_file(store, args.credentials)
            _print_json(write_antigravity_oauth_auth_json(cred_path, plugin_dir=args.plugin_dir))
            return 0

    if args.cmd == "spaces":
        if args.source == "vault":
            _print_json(vault.list_spaces(account=args.account, search=args.search, space_type=args.space_type, limit=args.limit))
        elif args.source == "live":
            _print_json(client.list_spaces(account=args.account, search=args.search, space_type=args.space_type, page_size=args.limit))
        else:
            cached = vault.list_spaces(account=args.account, search=args.search, space_type=args.space_type, limit=args.limit)
            _print_json(cached if cached else client.list_spaces(account=args.account, search=args.search, space_type=args.space_type, page_size=args.limit))
        return 0

    if args.cmd == "sync":
        if args.space:
            _print_json(client.sync_space(args.space, account=args.account, max_messages=args.max_messages, download_media=not args.no_media))
        else:
            _print_json(client.sync_all_spaces(account=args.account, all_accounts=args.all_accounts, max_messages_per_space=args.max_messages, download_media=not args.no_media))
        return 0

    if args.cmd == "import-takeout":
        _print_json(vault.import_takeout(args.takeout_dir, account=args.account, account_email=args.email, import_media=not args.no_media))
        return 0

    if args.cmd == "search":
        _print_json(
            vault.search_messages(
                query=args.query,
                account=args.account,
                space=args.space,
                sender=args.sender,
                since=args.since,
                until=args.until,
                has_media=args.has_media,
                mentions_me=args.mentions_me,
                regex=args.regex,
                context_messages=args.context,
                limit=args.limit,
            )
        )
        return 0

    if args.cmd == "digest":
        if args.sync:
            client.sync_all_spaces(account=args.account, all_accounts=(args.account is None), download_media=False)
        _print_json(vault.get_unread_digest(account=args.account, since=args.since))
        return 0

    if args.cmd == "export":
        _print_json(
            export_space(
                vault,
                args.space,
                account=args.account,
                output_dir=args.output,
                since=args.since,
                until=args.until,
                include_media=not args.no_media,
                media_only=args.media_only,
            )
        )
        return 0

    if args.cmd == "resume-export":
        _print_json(resume_export(vault, args.output_dir, expand_until_to_now=args.expand_until_to_now))
        return 0

    if args.cmd == "send":
        _print_json(
            client.send_message(
                args.space,
                args.text,
                account=args.account,
                thread_name=args.thread,
                thread_key=args.thread_key,
                attachments=args.attach or None,
                voice_message=bool(args.voice),
                voice_profile=args.voice_profile,
                dry_run=args.dry_run,
            )
        )
        return 0

    if args.cmd == "send-voice":
        _print_json(
            client.send_voice_message(
                args.space,
                audio_path=args.audio_path,
                text=args.text,
                voice_profile=args.voice_profile,
                account=args.account,
                dry_run=args.dry_run,
            )
        )
        return 0

    if args.cmd == "download-voice":
        _print_json(
            client.download_voice_message(
                args.space,
                account=args.account,
                play_index=args.play_index,
                output_path=args.output,
                message_id=args.message_id,
            )
        )
        return 0

    if args.cmd == "react":
        if args.rx_cmd == "list":
            if args.space and args.text_match and not args.message_id:
                _print_json(
                    client.list_message_reactions(
                        args.space,
                        message_id=args.message_id,
                        text_match=args.text_match,
                        account=args.account,
                    )
                )
            else:
                _print_json(
                    client.list_reactions(
                        args.message_id,
                        account=args.account,
                        space=args.space,
                        text_match=args.text_match or None,
                    )
                )
        elif args.rx_cmd == "add":
            _print_json(
                client.add_reaction(
                    args.message_id,
                    args.emoji,
                    account=args.account,
                    dry_run=args.dry_run,
                    space=args.space,
                    text_match=args.text_match or None,
                )
            )
        elif args.rx_cmd == "delete":
            _print_json(
                client.delete_reaction(
                    args.reaction_id,
                    account=args.account,
                    dry_run=args.dry_run,
                    message_id=args.message_id,
                    emoji=args.emoji,
                    space=args.space,
                    text_match=args.text_match or None,
                )
            )
        return 0

    if args.cmd == "webhook":
        if args.wh_cmd == "list":
            _print_json(store.list_webhooks())
        elif args.wh_cmd == "add":
            _print_json(store.add_webhook(args.name, args.url, args.description))
        elif args.wh_cmd == "remove":
            _print_json(store.remove_webhook(args.name))
        elif args.wh_cmd == "send":
            _print_json(client.send_webhook_message(args.name, args.text, thread_key=args.thread_key, dry_run=args.dry_run))
        return 0

    if args.cmd == "policy":
        if args.pol_cmd == "show":
            _print_json(policy.get_summary())
        elif args.pol_cmd == "lock":
            _print_json(policy.set_locked(True))
        elif args.pol_cmd == "unlock":
            _print_json(policy.set_locked(False))
        elif args.pol_cmd == "ignore-add":
            _print_json(policy.add_ignore(args.category, args.value))
        elif args.pol_cmd == "ignore-remove":
            _print_json(policy.remove_ignore(args.category, args.value, allow_when_locked=True))
        elif args.pol_cmd == "preset-on":
            _print_json(policy.enable_redaction_preset(args.preset))
        elif args.pol_cmd == "preset-off":
            _print_json(policy.disable_redaction_preset(args.preset, allow_when_locked=True))
        elif args.pol_cmd == "redact-term":
            _print_json(policy.add_redaction_term(args.term, replacement=args.replacement, whole_word=args.whole_word))
        return 0

    if args.cmd == "config":
        cfg_store = ConfigStore()
        try:
            if args.cfg_cmd == "show":
                _print_json(cfg_store.show(account=args.account))
            elif args.cfg_cmd == "set":
                raw_val = args.value
                try:
                    parsed_val = json.loads(raw_val)
                except json.JSONDecodeError:
                    parsed_val = raw_val
                _print_json(cfg_store.set_value(args.key, parsed_val, account=args.account))
            elif args.cfg_cmd == "reset":
                _print_json(cfg_store.set_value(args.key, None, account=args.account))
        except ConfigError as exc:
            _print_json({"status": "error", "error": str(exc), "error_type": type(exc).__name__})
            return 2
        return 0

    if args.cmd == "watch":
        if args.w_cmd == "list":
            _print_json(watcher.list_rules())
            return 0
        if args.w_cmd == "probe":
            res = watcher.fast_probe(
                account=args.account,
                hot_spaces=args.hot_spaces or None,
                force_all=bool(args.force_all),
                sync_changed_only=not bool(args.always_sync_hot),
                download_media=bool(args.download_media),
                advance_cursor=bool(args.advance_cursor),
            )
            _print_json(res)
            return 0 if res.get("status") == "ok" else 1
        if args.w_cmd == "run-once":
            _print_json(
                watcher.run_once(
                    account=args.account,
                    sync_first=not args.no_sync,
                    fast_probe=bool(args.fast_probe),
                    hot_spaces=args.hot_spaces or None,
                    dry_run=args.dry_run,
                )
            )
            return 0
        if args.w_cmd == "daemon":
            print(f"[roshi-google-chat-mcp] Watching every {args.interval}s (Ctrl+C to stop)...", file=sys.stderr)
            try:
                while True:
                    res = watcher.run_once(
                        account=args.account,
                        sync_first=True,
                        fast_probe=bool(args.fast_probe),
                        hot_spaces=args.hot_spaces or None,
                        dry_run=False,
                    )
                    if res["triggered_count"] or (res.get("outbox") or {}).get("due_count"):
                        _print_json(res)
                    time.sleep(max(3.0, args.interval))
            except KeyboardInterrupt:
                return 0

    if args.cmd == "hosting":
        mgr = get_hosting_manager()
        if args.h_cmd == "status":
            _print_json(mgr.status())
            return 0
        if args.h_cmd == "enable-intranet":
            _print_json(mgr.enable_intranet(require_auth=not args.no_auth, port=args.port))
            return 0
        if args.h_cmd == "disable-intranet":
            _print_json(mgr.disable_intranet())
            return 0
        if args.h_cmd == "rotate-token":
            _print_json(mgr.rotate_token())
            return 0
        if args.h_cmd == "stop":
            _print_json(mgr.stop())
            return 0
        if args.h_cmd == "start":
            if args.foreground:
                mgr.serve_forever(port=args.port)
                return 0
            _print_json(mgr.start_background_process(port=args.port))
            return 0
        if args.h_cmd == "serve":
            if args.mcp_http:
                mgr.serve_mcp_http(
                    mcp,
                    port=args.mcp_port,
                    dashboard_port=args.port,
                    streamable_http_path=args.mcp_path,
                    start_dashboard=True,
                )
            else:
                mgr.serve_forever(port=args.port)
            return 0
        if args.h_cmd == "serve-mcp-http":
            mgr.serve_mcp_http(
                mcp,
                port=args.port,
                dashboard_port=args.dashboard_port,
                streamable_http_path=args.path,
                start_dashboard=not args.no_dashboard,
            )
            return 0
        if args.h_cmd == "open-dashboard":
            open_kw: dict[str, Any] = {
                "port": args.port,
                "prefer_installed": not args.no_prefer_installed,
            }
            if args.browser:
                open_kw["browser"] = args.browser
            _print_json(open_dashboard_window(**open_kw))
            return 0
        if args.h_cmd == "install-app":
            inst_kw: dict[str, Any] = {
                "port": args.port if args.port is not None else mgr.load_config().port,
                "state_dir": mgr.state_dir,
                "create_desktop_shortcut": not args.no_desktop_shortcut,
            }
            if args.browser:
                inst_kw["browser"] = args.browser
            _print_json(install_local_desktop_app(**inst_kw))
            return 0

    if args.cmd == "serve-mcp-http":
        get_hosting_manager().serve_mcp_http(
            mcp,
            port=args.port,
            dashboard_port=args.dashboard_port,
            streamable_http_path=args.path,
            start_dashboard=not args.no_dashboard,
        )
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
