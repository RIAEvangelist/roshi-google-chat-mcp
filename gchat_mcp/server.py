"""Roshi's Google Chat MCP — Antigravity / MCP 2.x Server (The Buddha of Automated Communication).

Capabilities:
- Multi-account Google Chat across Workspace REST API v1 (OAuth 2.0 / Service Account),
  zero-GCP Web Sessions (persistent Chrome/Edge profile), and Incoming Webhooks
- Local SHA-256 SQLite FTS5 vault with non-destructive edit history & remote deletion shield
- Direct FTS5 + regex search with inclusive date ranges, ±N context, and anti-oracle redaction
- Crash-safe atomic exports (messages.json, threaded chat.md, searchable HTML gallery) + resume
- Strict lockable privacy policy (ignore lists + Luhn-validated PII & custom redaction)
- Declarative watch & trigger automation (reply, react, sync, export, webhook, Antigravity task, CLI)
- Local scheduled outbox queue, interactive Cards v2, emoji reactions, and unread digests
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import __version__
from .auth import (
    AccountStore,
    auth_security_summary,
    browser_login_web_session,
    connect_service_account,
    detect_installed_browsers,
    detect_system_browser_channel,
    get_env_sources_summary,
    get_preferred_browser,
    oauth_login_loopback,
    resolve_oauth_client_file,
    set_preferred_browser,
    setup_oauth_client,
    write_antigravity_oauth_auth_json,
)
from .client import GoogleChatClient, build_card_v2
from .config_store import ConfigError, ConfigStore
from .desktop_app import open_dashboard_window
from .exporter import export_space as run_export_space
from .exporter import resume_export as run_resume_export
from .hosting import get_hosting_manager
from .policy import PrivacyPolicy
from .vault import ChatVault
from .watcher import ChatWatchEngine

policy = PrivacyPolicy()
store = AccountStore()
vault = ChatVault(policy=policy)
client = GoogleChatClient(store=store, policy=policy, vault=vault)
watcher = ChatWatchEngine(client=client, vault=vault, policy=policy)

mcp = MCPServer(
    name="roshi-google-chat-mcp",
    instructions=(
        "Roshi's Google Chat MCP — The Buddha of Automated Communication. "
        "Connect personal Gmail or Google Workspace Chat accounts (REST API v1, zero-GCP Web Session, "
        "or Incoming Webhooks), sync into a SHA-256 SQLite FTS5 vault with edit/delete preservation, "
        "search with ±N context and anti-oracle redaction, export resumable threaded archives, "
        "enforce lockable ignore/redaction policies, watch & automate replies/tasks, schedule sends, "
        "and post interactive Cards v2. Always confirm before setting dry_run=False on sends or deletions."
    ),
)


def _structured_tool_error(exc: Exception, **context: Any) -> dict[str, Any]:
    """Return a structured JSON error payload instead of crashing MCP tool calls."""
    err_type = type(exc).__name__
    msg = str(exc) or err_type
    payload: dict[str, Any] = {
        "status": "error",
        "error": msg,
        "error_type": err_type,
        **context,
        "errors": [{"error": msg, "error_type": err_type, **context}],
    }
    low = msg.lower()
    if isinstance(exc, PermissionError) and any(
        tok in low for tok in ("remote debugging", "expired", "signed out", "reauth", "403")
    ):
        payload["action_required"] = "reauth_or_enable_remote_debugging"
        payload["setup_url"] = "https://roshi.chat.local/setup"
    return payload


# ----------------------------------------------------------------------
# 1. Diagnostics, Multi-Account Auth & Webhooks
# ----------------------------------------------------------------------


@mcp.tool(
    title="Google Chat Doctor",
    description=(
        "Diagnose Roshi's Google Chat MCP environment: browser availability for zero-GCP web mode, "
        "connected accounts (safe metadata only), registered webhooks, vault statistics, privacy lock "
        "state, watcher status, and sibling Roshi MCP readiness."
    ),
    annotations=ToolAnnotations(
        title="Google Chat Doctor",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def chat_doctor() -> dict[str, Any]:
    """Inspect environment readiness, accounts, vault health, privacy lock, and watcher status."""
    channel, browser_path = detect_system_browser_channel()
    playwright_ok = False
    try:
        import playwright  # noqa: F401

        playwright_ok = True
    except ImportError:
        playwright_ok = False

    transcription_plugin = (Path.home() / ".gemini" / "config" / "plugins" / "roshi-transcription-mcp").exists()

    try:
        config_summary: dict[str, Any] = ConfigStore(state_dir=store.state_dir).show()
    except ConfigError as exc:
        config_summary = {"status": "error", "error": str(exc), "error_type": type(exc).__name__}

    return {
        "version": __version__,
        "state_dir": str(store.state_dir),
        "config": config_summary,
        "browser_channel": channel,
        "browser_path": browser_path,
        "preferred_browser": get_preferred_browser(store.state_dir),
        "installed_browsers": detect_installed_browsers(),
        "playwright_installed": playwright_ok,
        "gcloud_installed": bool(shutil.which("gcloud")),
        "has_shared_oauth_client": store.shared_oauth_client_file.exists(),
        "auth_security": auth_security_summary(state_dir=store.state_dir),
        "default_account": store.get_default_alias(),
        "accounts": [a.safe_dict() for a in store.list_accounts()],
        "env_sources": get_env_sources_summary(),
        "webhooks": store.list_webhooks(),
        "vault": vault.stats(),
        "privacy": {
            "locked": policy.locked,
            "redaction_enabled": policy.redaction_enabled,
            "policy_path": str(policy.path),
        },
        "watcher": watcher.status(),
        "roshi_suite": {
            "roshi_transcription_mcp_installed": transcription_plugin,
            "roshi_signal_mcp_installed": (Path.home() / ".gemini" / "config" / "plugins" / "roshi-signal-mcp").exists(),
            "roshi_recorder_mcp_installed": (Path.home() / ".gemini" / "config" / "plugins" / "roshi-recorder-mcp").exists(),
        },
    }


@mcp.tool(
    title="Connect Google Chat Account",
    description=(
        "Connect a Google Chat account in one of three modes: "
        "'web' (zero-GCP Chrome/Edge session for personal Gmail & Workspace), "
        "'oauth' (official Google Chat REST API v1 via OAuth 2.0 loopback flow), or "
        "'service_account' (Google Chat App / Workspace delegated service account JSON)."
    ),
    annotations=ToolAnnotations(
        title="Connect Google Chat Account",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def connect_account(
    mode: str = "web",
    alias: str | None = None,
    authuser: int = 0,
    credentials_path: str | None = None,
    subject: str = "",
    scopes: list[str] | None = None,
    headless: bool = False,
    make_default: bool = False,
    timeout_seconds: int = 180,
    browser: str | None = None,
    use_live_browser: bool | None = None,
) -> dict[str, Any]:
    """Connect a Google Chat account and store tokens/session cookies privately.

    Args:
        mode: 'web', 'oauth', or 'service_account'.
        alias: Friendly account label (e.g. 'personal', 'work').
        authuser: Google account index for web mode (`chat.google.com/u/{authuser}/`).
        credentials_path: Path to OAuth `credentials.json` or Service Account JSON key.
        subject: Optional Workspace user email for service account domain-wide delegation.
        scopes: Optional list of custom OAuth scopes.
        headless: For web mode, set True for silent session refresh after initial login.
        make_default: Set this account as the default account.
        timeout_seconds: Interactive login timeout in seconds (default 180).
        browser: Optional system browser choice ('chrome', 'msedge', 'brave', 'vivaldi', 'firefox', 'system', or executable path).
        use_live_browser: For web mode, True attaches to the running browser profile (automatically opening chrome://inspect/#remote-debugging with instructions if not yet enabled); False uses a dedicated profile; None auto-attaches when enabled.
    """
    m = mode.strip().lower()
    if browser and browser.strip().lower() != "auto":
        set_preferred_browser(browser, state_dir=store.state_dir)
    if m == "web":
        return browser_login_web_session(
            store,
            alias=alias,
            authuser=authuser,
            headless=headless,
            timeout_seconds=timeout_seconds,
            make_default=make_default,
            browser=browser,
            use_live_browser=use_live_browser,
        )
    if m == "oauth":
        return oauth_login_loopback(
            store,
            credentials_path=credentials_path,
            alias=alias,
            scopes=scopes,
            timeout_seconds=timeout_seconds,
            make_default=make_default,
            browser=browser,
        )
    if m == "service_account":
        if not credentials_path:
            raise ValueError("mode='service_account' requires `credentials_path` pointing to a service account JSON.")
        return connect_service_account(
            store,
            service_account_path=credentials_path,
            alias=alias,
            subject=subject,
            scopes=scopes,
            make_default=make_default,
        )
    raise ValueError("Invalid mode. Use 'web', 'oauth', or 'service_account'.")


@mcp.tool(
    title="Setup OAuth Credentials Helper",
    description=(
        "Create, auto-import from Downloads, or guide Google Cloud Console setup for a reusable "
        "Google Chat Desktop OAuth credentials.json (~/.roshi-google-chat-mcp/oauth_client.json). "
        "Supports enabling chat.googleapis.com via gcloud, opening the exact Cloud Console pages, "
        "importing client_secret_*.json from ~/Downloads, writing credentials.json from client_id + "
        "client_secret, and optionally launching OAuth sign-in immediately."
    ),
    annotations=ToolAnnotations(
        title="Setup OAuth Credentials Helper",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def setup_oauth(
    credentials_path: str | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    project_id: str = "",
    import_from_downloads: bool = False,
    downloads_dir: str | None = None,
    enable_api_with_gcloud: bool = False,
    gcp_project: str | None = None,
    open_console: bool = False,
    connect_immediately: bool = False,
    alias: str | None = None,
    make_default: bool = False,
    timeout_seconds: int = 180,
    sync_antigravity_auth_json: bool = True,
    browser: str | None = None,
) -> dict[str, Any]:
    """Create or import a reusable Google Chat OAuth Desktop client JSON (zero secret leakage)."""
    return setup_oauth_client(
        store,
        credentials_path=credentials_path,
        client_id=client_id,
        client_secret=client_secret,
        project_id=project_id,
        import_from_downloads=import_from_downloads,
        downloads_dir=downloads_dir,
        enable_api_with_gcloud=enable_api_with_gcloud,
        gcp_project=gcp_project,
        open_console=open_console,
        connect_immediately=connect_immediately,
        alias=alias,
        make_default=make_default,
        timeout_seconds=timeout_seconds,
        sync_antigravity_auth_json=sync_antigravity_auth_json,
        browser=browser,
    )


@mcp.tool(
    title="List Connected Accounts",
    description=(
        "List all connected Google Chat accounts with labels, default status, and active environment "
        "auth/account source flags (safe metadata only, zero credentials)."
    ),
    annotations=ToolAnnotations(
        title="List Connected Accounts",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def list_accounts() -> dict[str, Any]:
    """Return all connected Google Chat accounts (with labels & is_default) plus safe env_sources flags."""
    return {
        "default_account": store.get_default_alias(),
        "accounts": [a.safe_dict() for a in store.list_accounts()],
        "env_sources": get_env_sources_summary(),
    }


@mcp.tool(
    title="Manage Connected Accounts",
    description=(
        "Unified multi-account manager: list accounts, set the default account, add/remove human-friendly "
        "account labels (e.g. 'work', 'personal', 'temple'), remove an account profile, or sync your local "
        "GCP Desktop OAuth client into Antigravity's plugin auth.json (`action='list'|'set_default'|"
        "'add_label'|'remove_label'|'remove'|'sync_antigravity_oauth'`)."
    ),
    annotations=ToolAnnotations(
        title="Manage Connected Accounts",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    ),
)
def manage_accounts(
    action: str = "list",
    account: str | None = None,
    label: str | None = None,
) -> dict[str, Any]:
    """Manage multi-account profiles, labels, default selection, and Antigravity OAuth auth.json sync.

    Args:
        action: 'list', 'set_default', 'add_label', 'remove_label', 'remove', or 'sync_antigravity_oauth'.
        account: Target account alias, email, or existing label (required for set_default/add_label/remove_label/remove).
        label: Label text to add or remove (required for add_label/remove_label).
    """
    act = action.strip().lower()
    if act == "list":
        return list_accounts()
    if act == "set_default":
        if not account:
            raise ValueError("action='set_default' requires `account`.")
        prof = store.set_default_account(account)
        return {
            "status": "default_updated",
            "default_account": prof.alias,
            "account": prof.safe_dict(),
        }
    if act == "add_label":
        if not account or not label:
            raise ValueError("action='add_label' requires both `account` and `label`.")
        prof = store.add_label(account, label)
        return {
            "status": "label_added",
            "account": prof.safe_dict(),
        }
    if act == "remove_label":
        if not account or not label:
            raise ValueError("action='remove_label' requires both `account` and `label`.")
        prof = store.remove_label(account, label)
        return {
            "status": "label_removed",
            "account": prof.safe_dict(),
        }
    if act == "remove":
        if not account:
            raise ValueError("action='remove' requires `account`.")
        return {"status": "removed", **store.remove_account(account)}
    if act == "sync_antigravity_oauth":
        cred_path = resolve_oauth_client_file(store)
        return write_antigravity_oauth_auth_json(cred_path)
    raise ValueError(
        "Invalid action. Use 'list', 'set_default', 'add_label', 'remove_label', 'remove', or 'sync_antigravity_oauth'."
    )


@mcp.tool(
    title="Manage Incoming Webhooks",
    description=(
        "Add, list, or remove named Google Chat Incoming Webhooks stored privately in "
        "~/.roshi-google-chat-mcp/webhooks.json (secret tokens are always masked in outputs)."
    ),
    annotations=ToolAnnotations(
        title="Manage Incoming Webhooks",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def manage_webhooks(
    action: str = "list",
    name: str | None = None,
    url: str | None = None,
    description: str = "",
) -> dict[str, Any]:
    """Manage named Incoming Webhooks.

    Args:
        action: 'list', 'add', or 'remove'.
        name: Friendly webhook alias (e.g. 'ops-alerts').
        url: Full https://chat.googleapis.com/v1/spaces/.../messages?key=...&token=... URL (for add).
        description: Optional human note describing the target space.
    """
    act = action.strip().lower()
    if act == "list":
        return {"webhooks": store.list_webhooks()}
    if act == "add":
        if not name or not url:
            raise ValueError("action='add' requires both `name` and `url`.")
        return {"status": "saved", "webhook": store.add_webhook(name, url, description)}
    if act == "remove":
        if not name:
            raise ValueError("action='remove' requires `name`.")
        return store.remove_webhook(name)
    raise ValueError("Invalid action. Use 'list', 'add', or 'remove'.")


# ----------------------------------------------------------------------
# 2. Spaces, Members & Read State
# ----------------------------------------------------------------------


@mcp.tool(
    title="List Google Chat Spaces",
    description=(
        "List non-ignored Google Chat spaces, group chats, and DMs from the local vault or live API "
        "(source='auto'|'vault'|'live')."
    ),
    annotations=ToolAnnotations(
        title="List Google Chat Spaces",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def list_spaces(
    account: str | None = None,
    source: str = "auto",
    search: str | None = None,
    space_type: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """List Google Chat spaces & DMs.

    Args:
        account: Account alias or email (defaults to default account; None lists all accounts in vault).
        source: 'auto' (vault if populated else live), 'vault' (instant offline), or 'live'.
        search: Optional case-insensitive name/ID filter.
        space_type: Optional filter: 'SPACE', 'GROUP_CHAT', or 'DIRECT_MESSAGE'.
        limit: Max spaces to return (default 100).
    """
    src = source.strip().lower()
    try:
        if src == "vault":
            items = vault.list_spaces(account=account, search=search, space_type=space_type, limit=limit)
            return {"source": "vault", "count": len(items), "spaces": items}
        if src == "auto":
            items = vault.list_spaces(account=account, search=search, space_type=space_type, limit=limit)
            if items:
                return {"source": "vault", "count": len(items), "spaces": items}
        return client.list_spaces(account=account, search=search, space_type=space_type, page_size=limit)
    except Exception as exc:
        return _structured_tool_error(
            exc,
            source=src,
            account=account,
            count=0,
            spaces=[],
        )


@mcp.tool(
    title="Get Space or Find DM",
    description="Inspect a Google Chat space by name/ID, or locate a 1:1 Direct Message space by user email/ID.",
    annotations=ToolAnnotations(
        title="Get Space or Find DM",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def get_space(
    space: str | None = None,
    find_dm_user: str | None = None,
    account: str | None = None,
) -> dict[str, Any]:
    """Retrieve space details or find a 1:1 DM space with a user."""
    if find_dm_user:
        return client.find_dm(find_dm_user, account=account)
    if not space:
        raise ValueError("Provide either `space` or `find_dm_user`.")
    return client.get_space(space, account=account)


@mcp.tool(
    title="List Space Members",
    description="List members and roles in a Google Chat space (omitting ignored senders).",
    annotations=ToolAnnotations(
        title="List Space Members",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def list_members(
    space: str,
    account: str | None = None,
    source: str = "auto",
) -> dict[str, Any]:
    """List human and bot memberships in a space."""
    if source.strip().lower() == "vault":
        m = vault.list_members(space, account=account)
        return {"source": "vault", "space": space, "count": len(m), "members": m}
    if source.strip().lower() == "auto":
        cached = vault.list_members(space, account=account)
        if cached:
            return {"source": "vault", "space": space, "count": len(cached), "members": cached}
    return client.list_members(space, account=account)


@mcp.tool(
    title="Create Google Chat Space",
    description="Create or setup a new Google Chat space with optional initial members (defaults to dry_run=True).",
    annotations=ToolAnnotations(
        title="Create Google Chat Space",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def create_space(
    display_name: str,
    account: str | None = None,
    space_type: str = "SPACE",
    member_emails: list[str] | None = None,
    external_user_allowed: bool = False,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Create a space (preview safely with dry_run=True first)."""
    return client.create_space(
        display_name,
        account=account,
        space_type=space_type,
        member_emails=member_emails,
        external_user_allowed=external_user_allowed,
        dry_run=dry_run,
    )


@mcp.tool(
    title="Manage Space Read State",
    description="Inspect or update your read cursor (`lastReadTime`) for a Google Chat space.",
    annotations=ToolAnnotations(
        title="Manage Space Read State",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def manage_read_state(
    space: str,
    action: str = "get",
    last_read_time: str | None = None,
    account: str | None = None,
) -> dict[str, Any]:
    """Get or mark a space as read (`action='get'` or `action='mark_read'`)."""
    act = action.strip().lower()
    if act == "get":
        return client.get_read_state(space, account=account)
    if act == "mark_read":
        return client.update_read_state(space, last_read_time=last_read_time, account=account)
    raise ValueError("Invalid action. Use 'get' or 'mark_read'.")


# ----------------------------------------------------------------------
# 3. Reading, Threading, Searching, Digests & Attachment Extraction
# ----------------------------------------------------------------------


@mcp.tool(
    title="Get Google Chat Messages",
    description=(
        "Read messages from a Google Chat space with inclusive date range (`since`/`until`), "
        "thread filter, sender filter, media filter, and search. Enforces ignore list & redaction."
    ),
    annotations=ToolAnnotations(
        title="Get Google Chat Messages",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def get_messages(
    space: str,
    account: str | None = None,
    source: str = "auto",
    thread_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    sender: str | None = None,
    has_media: bool = False,
    search: str | None = None,
    ascending: bool = False,
    limit: int = 50,
    max_age_seconds: int = 300,
    download_media: bool = False,
) -> dict[str, Any]:
    """Read messages from a space (from local vault or live sync; auto-refreshes stale caches)."""
    src = source.strip().lower()
    eff_max_age = max(0, int(max_age_seconds))
    effective_source = "vault_cache"
    sync_error = ""
    stale_warning = ""

    if src == "live":
        client.sync_space(space, account=account, max_messages=max(limit, 100), download_media=download_media)
        effective_source = "live"
    elif src == "auto":
        sp = vault.resolve_space(space, account=account)
        age = vault.space_sync_age_seconds(sp)
        needs_refresh = (sp is None) or (age is None) or (eff_max_age == 0) or (age > eff_max_age)
        if needs_refresh:
            try:
                client.sync_space(space, account=account, max_messages=max(limit, 100), download_media=download_media)
                effective_source = "auto_refreshed"
            except Exception as exc:
                if sp is None:
                    raise
                effective_source = "vault_stale_fallback"
                sync_error = str(exc)
                stale_warning = (
                    f"Cached vault messages returned because live auto-refresh failed ({exc}); "
                    f"last_synced_at={sp.get('last_synced_at') or 'never'} (age={age}s)."
                )
    elif src == "vault":
        effective_source = "vault_cache"

    res = vault.get_messages(
        space=space,
        account=account,
        thread_id=thread_id,
        since=since,
        until=until,
        sender=sender,
        has_media=has_media,
        search=search,
        ascending=ascending,
        limit=limit,
    )
    age_after = res.get("stale_seconds")
    fresh = bool(age_after is not None and (eff_max_age == 0 or age_after <= eff_max_age))
    if not fresh and not stale_warning and effective_source == "vault_cache" and age_after is not None and age_after > eff_max_age:
        stale_warning = (
            f"Vault cache for {res['space']['space_id']} is {int(age_after)}s old "
            f"(last_synced_at={res.get('last_synced_at') or 'never'}). Pass source='live' or source='auto' to refresh."
        )
    res["source"] = effective_source
    res["cache"] = {
        "last_synced_at": res.get("last_synced_at", ""),
        "stale_seconds": age_after,
        "max_age_seconds": eff_max_age,
        "fresh": fresh,
        "source": effective_source,
    }
    if stale_warning:
        res["stale_warning"] = stale_warning
    if sync_error:
        res["sync_error"] = sync_error
    return res


@mcp.tool(
    title="Get Conversation Thread",
    description="Read an entire Google Chat thread chronologically with reactions, attachments, and edit history.",
    annotations=ToolAnnotations(
        title="Get Conversation Thread",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def get_thread(
    space: str,
    thread_id: str,
    account: str | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Read all messages in a thread oldest-first."""
    return vault.get_messages(
        space=space,
        account=account,
        thread_id=thread_id,
        ascending=True,
        limit=limit,
    )


@mcp.tool(
    title="Search Google Chat Messages",
    description=(
        "Search non-ignored Google Chat messages directly in the SQLite FTS5 vault with inclusive "
        "date ranges (`since`/`until`), sender/space/thread/media/`mentions_me` filters, regex, "
        "pagination, ±N surrounding context messages, and anti-oracle post-redaction matching."
    ),
    annotations=ToolAnnotations(
        title="Search Google Chat Messages",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def search_messages(
    query: str = "",
    account: str | None = None,
    space: str | None = None,
    thread_id: str | None = None,
    sender: str | None = None,
    since: str | None = None,
    until: str | None = None,
    has_media: bool = False,
    mentions_me: bool = False,
    regex: bool = False,
    context_messages: int = 0,
    offset: int = 0,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Search message text and attachment filenames across synced/imported Google Chat spaces."""
    return vault.search_messages(
        query=query,
        account=account,
        space=space,
        thread_id=thread_id,
        sender=sender,
        since=since,
        until=until,
        has_media=has_media,
        mentions_me=mentions_me,
        regex=regex,
        context_messages=context_messages,
        offset=offset,
        limit=limit,
    )


@mcp.tool(
    title="Get Unread & Mentions Digest",
    description=(
        "Generate a calm, structured cross-account digest of unread spaces, @mentions directed at you, "
        "recent activity, and any remote-deletion preservation alerts."
    ),
    annotations=ToolAnnotations(
        title="Get Unread & Mentions Digest",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def get_unread_digest(
    account: str | None = None,
    since: str = "24h",
    limit_per_space: int = 5,
    sync_first: bool = False,
) -> dict[str, Any]:
    """Summarize unread activity and @mentions across connected accounts."""
    if sync_first:
        client.sync_all_spaces(account=account, all_accounts=(account is None), download_media=False)
    return vault.get_unread_digest(account=account, since=since, limit_per_space=limit_per_space)


@mcp.tool(
    title="Extract Chat Attachment",
    description=(
        "Copy or download a single message attachment to a local file path with SHA-256 verification "
        "(blocked if conversation/message is ignored or blocked by redaction policy). "
        "For untranscribed web voice messages, pass `space` (or use `download_voice_message`) to "
        "silently capture and download the authenticated audio stream."
    ),
    annotations=ToolAnnotations(
        title="Extract Chat Attachment",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def extract_attachment(
    message_id: str = "",
    attachment_index: int = 0,
    account: str | None = None,
    output_path: str | None = None,
    space: str | None = None,
    play_index: int = -1,
) -> dict[str, Any]:
    """Extract a message attachment from the vault (or download live / web voice audio if needed)."""
    if not message_id and space:
        return client.download_voice_message(
            space=space,
            account=account,
            play_index=play_index,
            output_path=output_path,
        )
    target_msg = vault.get_message(message_id, account=account)
    if target_msg is None:
        raise LookupError(f"Message {message_id!r} not found (or blocked by privacy ignore policy).")
    message_id = target_msg["message_id"]
    atts = target_msg.get("attachments") or []
    if not atts:
        prof = store.get_account(target_msg["account"])
        if prof.mode == "web":
            return client.download_voice_message(
                space=space or target_msg["space_id"],
                account=target_msg["account"],
                play_index=play_index,
                output_path=output_path,
                message_id=message_id,
            )
    if attachment_index < 0 or attachment_index >= len(atts):
        raise IndexError(f"Attachment index {attachment_index} out of range (message has {len(atts)} attachments).")
    att = atts[attachment_index]
    if att.get("blockedByRedaction"):
        raise PermissionError("Attachment extraction blocked by `blockMediaOnRedacted` privacy policy.")

    rec = vault.get_attachment_record(message_id, attachment_index, account=target_msg["account"])
    local_src = Path(rec["local_path"]) if (rec and rec.get("local_path")) else None
    if not local_src or not local_src.exists():
        rname = att.get("resource_name")
        dl_url = str(att.get("download_uri") or att.get("thumbnail_uri") or "").strip()
        file_name = str(att.get("content_name") or att.get("name") or "attachment.bin").strip().rstrip(".")
        content_type = att.get("content_type") or "application/octet-stream"
        if rname:
            blob = client.download_media_bytes(rname, account=target_msg["account"])
            rec_rname = rname
        else:
            prof = store.get_account(target_msg["account"])
            ctype = str(content_type).lower()
            if prof.mode == "web" and dl_url and str(att.get("kind") or "") != "drive":
                blob, dl_ctype, ext = client.download_web_attachment(
                    att, account=target_msg["account"]
                )
                rec_rname = f"web_att:{target_msg['space_id']}:{att.get('attachment_id') or attachment_index}"
                if not content_type or content_type in ("image/*", "application/octet-stream"):
                    content_type = dl_ctype
                if not Path(str(file_name)).suffix and ext:
                    file_name = f"{file_name}{ext}"
            elif prof.mode == "web" and ("audio" in ctype or not ctype):
                return client.download_voice_message(
                    space=space or target_msg["space_id"],
                    account=target_msg["account"],
                    play_index=play_index,
                    output_path=output_path,
                    message_id=message_id,
                )
            else:
                raise FileNotFoundError("Attachment is not in the local vault and has no downloadable API resource_name.")
        rec = vault.record_attachment_file(
            account=target_msg["account"],
            space_id=target_msg["space_id"],
            message_id=message_id,
            attachment_index=attachment_index,
            resource_name=rec_rname,
            file_name=file_name,
            content_type=content_type,
            data=blob,
        )
        local_src = Path(rec["local_path"])

    final_path = local_src
    if output_path:
        dest = Path(output_path).expanduser().resolve()
        if dest.is_dir():
            dest = dest / local_src.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(local_src, dest)
        final_path = dest

    return {
        "message_id": message_id,
        "attachment_index": attachment_index,
        "path": str(final_path),
        "sha256": rec["sha256"] if rec else "",
        "size_bytes": final_path.stat().st_size,
        "file_name": att.get("content_name") or att.get("name") or final_path.name,
        "content_type": (rec.get("content_type") if rec else "") or att.get("content_type") or "",
    }


@mcp.tool(
    title="Download Voice Message Audio",
    description=(
        "Silently capture and download an untranscribed Google Chat voice message in web mode "
        "(muted playback hook with immediate pause so zero audio plays aloud) using the account's "
        "TWiN's Bridge session cookies into the SHA-256 vault and optional `output_path`."
    ),
    annotations=ToolAnnotations(
        title="Download Voice Message Audio",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def download_voice_message(
    space: str,
    account: str | None = None,
    play_index: int = -1,
    output_path: str | None = None,
    message_id: str | None = None,
) -> dict[str, Any]:
    """Capture and download a received voice message in a Google Chat space (defaults to latest: play_index=-1)."""
    try:
        return client.download_voice_message(
            space=space,
            account=account,
            play_index=play_index,
            output_path=output_path,
            message_id=message_id,
        )
    except Exception as exc:
        return _structured_tool_error(
            exc,
            account=account,
            space=space,
            play_index=play_index,
        )


# ----------------------------------------------------------------------
# 4. Sync, Google Takeout Import & Resumable Exports
# ----------------------------------------------------------------------


@mcp.tool(
    title="Sync Spaces to Local Vault",
    description=(
        "Incrementally sync one space or all spaces across accounts into the SHA-256 SQLite FTS5 vault. "
        "Preserves edit histories and stamps `deleted_remotely_at` without ever erasing local evidence."
    ),
    annotations=ToolAnnotations(
        title="Sync Spaces to Local Vault",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def sync_spaces(
    space: str | None = None,
    account: str | None = None,
    all_accounts: bool = False,
    max_messages_per_space: int | None = None,
    download_media: bool = True,
) -> dict[str, Any]:
    """Sync one space or all spaces into `~/RoshiGoogleChat/vault.db`."""
    try:
        if space:
            return client.sync_space(
                space,
                account=account,
                max_messages=max_messages_per_space,
                download_media=download_media,
            )
        return client.sync_all_spaces(
            account=account,
            all_accounts=all_accounts,
            max_messages_per_space=max_messages_per_space,
            download_media=download_media,
        )
    except Exception as exc:
        return _structured_tool_error(
            exc,
            synced_spaces=0,
            account=account,
            space=space,
            results=[],
            vault_stats=vault.stats(),
        )


@mcp.tool(
    title="Import Google Takeout Chat Archive",
    description=(
        "Import an extracted Google Takeout Google Chat folder (`messages.json`, `group_info.json`, "
        "and media files) into the local SHA-256 SQLite FTS5 vault for offline search and export."
    ),
    annotations=ToolAnnotations(
        title="Import Google Takeout Chat Archive",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def import_takeout(
    takeout_dir: str,
    account: str = "takeout",
    account_email: str = "",
    import_media: bool = True,
) -> dict[str, Any]:
    """Import Google Takeout Google Chat folders into the vault."""
    return vault.import_takeout(
        takeout_dir,
        account=account,
        account_email=account_email,
        import_media=import_media,
    )


@mcp.tool(
    title="Export Google Chat Space",
    description=(
        "Crash-safe atomic export of a Google Chat space + media into `messages.json`, threaded `chat.md`, "
        "searchable `index.html` gallery, and resumable `manifest.json`. Enforces ignore list & redaction."
    ),
    annotations=ToolAnnotations(
        title="Export Google Chat Space",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def export_space(
    space: str,
    account: str | None = None,
    output_dir: str | None = None,
    since: str | None = None,
    until: str | None = None,
    thread_id: str | None = None,
    include_media: bool = True,
    media_only: bool = False,
    formats: list[str] | None = None,
    skip_existing: bool = True,
) -> dict[str, Any]:
    """Export messages and SHA-256 media for a space (defaults to ~/GoogleChatExports/<acct>/<space>)."""
    return run_export_space(
        vault=vault,
        space=space,
        account=account,
        output_dir=output_dir,
        since=since,
        until=until,
        thread_id=thread_id,
        include_media=include_media,
        media_only=media_only,
        formats=formats or ["json", "markdown", "html"],
        skip_existing=skip_existing,
    )


@mcp.tool(
    title="Resume Google Chat Export",
    description=(
        "Resume an interrupted export, clean leftover .part files, repair missing/corrupt media, "
        "backfill newly downloaded attachments, and append newly arrived messages."
    ),
    annotations=ToolAnnotations(
        title="Resume Google Chat Export",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def resume_export(
    output_dir: str,
    since: str | None = None,
    until: str | None = None,
    expand_until_to_now: bool = False,
) -> dict[str, Any]:
    """Resume, repair, or backfill an existing export folder containing manifest.json."""
    return run_resume_export(
        vault=vault,
        output_dir=output_dir,
        since=since,
        until=until,
        expand_until_to_now=expand_until_to_now,
    )


# ----------------------------------------------------------------------
# 5. Sending, Cards v2, Webhooks, Editing, Deleting & Reactions
# ----------------------------------------------------------------------


@mcp.tool(
    title="Send Google Chat Message",
    description=(
        "Send a text message, thread reply, local file attachments, or an optional native inline voice "
        "message (`voice_message=True`) to a Google Chat space. "
        "In mode='web', plain `@Name` / `@Display Name` / `@all` tokens outside code spans "
        "(e.g., `@Roshi`, `@E`, `@Kestrel`, `@Rowan`, `@all`) automatically resolve into real clickable "
        "Google Chat `@mention` chips — NEVER wrap mentions in square brackets (`@[Name]` fails to tag "
        "and leaves literal brackets). "
        "Defaults to dry_run=True for safe preview; always confirm with the user before dry_run=False."
    ),
    annotations=ToolAnnotations(
        title="Send Google Chat Message",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def send_message(
    space: str,
    text: str = "",
    account: str | None = None,
    thread_name: str | None = None,
    thread_key: str | None = None,
    attachments: list[str] | None = None,
    voice_message: bool = False,
    voice_profile: str | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Send text, attachments, or a native inline voice message to a space or specific thread."""
    try:
        return client.send_message(
            space=space,
            text=text,
            account=account,
            thread_name=thread_name,
            thread_key=thread_key,
            attachments=attachments,
            voice_message=voice_message,
            voice_profile=voice_profile,
            dry_run=dry_run,
        )
    except Exception as exc:
        return _structured_tool_error(
            exc,
            dry_run=dry_run,
            account=account,
            space=space,
        )


@mcp.tool(
    title="Send Native Voice Message",
    description=(
        "Send a native inline Google Chat voice message in web mode from either a local audio file "
        "(`audio_path`: .mp3/.wav/.m4a/.ogg) OR spoken `text` auto-synthesized via Roshi's Speech MCP "
        "(https://roshi.speech.local/ using optional `voice_profile`). Uses safe chunked Web Audio "
        "injection via TWiN's Bridge / CDP with 1ms mic-enumeration priming and zero room-audio capture. "
        "Defaults to dry_run=True for safe preview; always confirm with the user before dry_run=False."
    ),
    annotations=ToolAnnotations(
        title="Send Native Voice Message",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def send_voice_message(
    space: str,
    audio_path: str | None = None,
    text: str | None = None,
    voice_profile: str | None = None,
    account: str | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Send a native inline voice message to a Google Chat space (defaults to dry_run=True)."""
    try:
        return client.send_voice_message(
            space=space,
            audio_path=audio_path,
            text=text,
            voice_profile=voice_profile,
            account=account,
            dry_run=dry_run,
        )
    except Exception as exc:
        return _structured_tool_error(
            exc,
            dry_run=dry_run,
            account=account,
            space=space,
            audio_path=audio_path,
        )


@mcp.tool(
    title="Send Interactive Card v2",
    description=(
        "Send a structured Google Chat Card v2 (title, subtitle, body, key-value fields, link buttons) "
        "to a space or named Incoming Webhook. Defaults to dry_run=True."
    ),
    annotations=ToolAnnotations(
        title="Send Interactive Card v2",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def send_card_message(
    title: str,
    space: str | None = None,
    webhook: str | None = None,
    subtitle: str = "",
    body_text: str = "",
    key_values: list[dict[str, str]] | None = None,
    buttons: list[dict[str, str]] | None = None,
    fallback_text: str = "",
    thread_name: str | None = None,
    thread_key: str | None = None,
    account: str | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Send a rich Google Chat Card v2 to either a space or a registered webhook."""
    try:
        cards = build_card_v2(
            title=title,
            subtitle=subtitle,
            body_text=body_text,
            key_values=key_values,
            buttons=buttons,
        )
        if webhook:
            return client.send_webhook_message(
                webhook=webhook,
                text=fallback_text,
                thread_key=thread_key,
                cards_v2=cards,
                dry_run=dry_run,
            )
        if not space:
            raise ValueError("Provide either `space` or `webhook`.")
        return client.send_message(
            space=space,
            text=fallback_text,
            account=account,
            thread_name=thread_name,
            thread_key=thread_key,
            cards_v2=cards,
            dry_run=dry_run,
        )
    except Exception as exc:
        return _structured_tool_error(
            exc,
            dry_run=dry_run,
            account=account,
            space=space,
            webhook=webhook,
        )


@mcp.tool(
    title="Send Incoming Webhook Message",
    description="Post a text message directly to a named Google Chat Incoming Webhook (defaults to dry_run=True).",
    annotations=ToolAnnotations(
        title="Send Incoming Webhook Message",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def send_webhook_message(
    webhook: str = "",
    text: str = "",
    thread_key: str | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Send a message via a registered Incoming Webhook name, https URL, or GCHAT_WEBHOOK_URL fallback."""
    return client.send_webhook_message(
        webhook=webhook,
        text=text,
        thread_key=thread_key,
        dry_run=dry_run,
    )


@mcp.tool(
    title="Update or Delete Message",
    description=(
        "Edit (`action='update'`) or delete (`action='delete'`) a Google Chat message. "
        "Defaults to dry_run=True; local vault preserves prior text and remote-deletion timestamps."
    ),
    annotations=ToolAnnotations(
        title="Update or Delete Message",
        read_only_hint=False,
        destructive_hint=True,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def manage_message(
    action: str,
    message_id: str,
    new_text: str = "",
    force: bool = False,
    account: str | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Update or delete a message with dry_run safeguard."""
    act = action.strip().lower()
    if act == "update":
        if not new_text:
            raise ValueError("action='update' requires `new_text`.")
        return client.update_message(message_id, new_text, account=account, dry_run=dry_run)
    if act == "delete":
        return client.delete_message(message_id, account=account, force=force, dry_run=dry_run)
    raise ValueError("Invalid action. Use 'update' or 'delete'.")


@mcp.tool(
    title="Manage Emoji Reactions",
    description=(
        "List (`action='list'`), add (`action='add'`), or remove (`action='delete'`) emoji reactions on a message "
        "across REST API v1 and zero-GCP Web Mode (`mode='web'`). In web mode, supports Unicode emojis or shortcodes "
        "and `delete` via either `reaction_id` or `message_id` + `emoji`."
    ),
    annotations=ToolAnnotations(
        title="Manage Emoji Reactions",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
)
def manage_reaction(
    action: str,
    message_id: str = "",
    emoji: str = "",
    reaction_id: str = "",
    account: str | None = None,
    dry_run: bool = False,
    space: str | None = None,
    text_match: str | None = None,
) -> dict[str, Any]:
    """List, add, or delete Unicode/shortcode emoji reactions across REST and Web modes."""
    act = action.strip().lower()
    if act == "list":
        if not message_id and not (space and text_match):
            raise ValueError("action='list' requires `message_id` (or `space` + `text_match`).")
        try:
            if space and text_match and not message_id:
                return client.list_message_reactions(
                    space,
                    message_id=message_id,
                    text_match=text_match,
                    account=account,
                )
            return client.list_reactions(
                message_id,
                account=account,
                space=space,
                text_match=text_match,
            )
        except Exception as exc:
            return _structured_tool_error(
                exc,
                action=act,
                account=account,
                space=space,
                message_id=message_id,
            )
    if act == "add":
        if (not message_id and not (space and text_match)) or not emoji:
            raise ValueError("action='add' requires (`message_id` or `space` + `text_match`) and `emoji` (e.g. '✅').")
        try:
            return client.add_reaction(
                message_id,
                emoji,
                account=account,
                dry_run=dry_run,
                space=space,
                text_match=text_match,
            )
        except Exception as exc:
            return _structured_tool_error(
                exc,
                action=act,
                dry_run=dry_run,
                account=account,
                space=space,
                message_id=message_id,
                emoji=emoji,
            )
    if act == "delete":
        if not reaction_id and not ((message_id or (space and text_match)) and emoji):
            raise ValueError(
                "action='delete' requires `reaction_id` or both `message_id` (or `space` + `text_match`) and `emoji`."
            )
        try:
            return client.delete_reaction(
                reaction_id,
                account=account,
                dry_run=dry_run,
                message_id=message_id,
                emoji=emoji,
                space=space,
                text_match=text_match,
            )
        except Exception as exc:
            return _structured_tool_error(
                exc,
                action=act,
                dry_run=dry_run,
                account=account,
                space=space,
                message_id=message_id,
                emoji=emoji,
                reaction_id=reaction_id,
            )
    raise ValueError("Invalid action. Use 'list', 'add', or 'delete'.")


# ----------------------------------------------------------------------
# 6. Privacy Policy: Strict Ignore List & Text Redaction
# ----------------------------------------------------------------------


@mcp.tool(
    title="Get Privacy Policy",
    description="Inspect active ignore lists, redaction presets/rules, CLI lock status, and policy file path.",
    annotations=ToolAnnotations(
        title="Get Privacy Policy",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def get_privacy_policy() -> dict[str, Any]:
    """Return active privacy policy configuration and available built-in presets."""
    return policy.get_summary()


@mcp.tool(
    title="Manage Ignore List",
    description=(
        "Add or remove entries from the strict Google Chat ignore list (`accounts`, `spaces`, `threads`, "
        "`senders`, `keywords`, `regexes`) or toggle `set_block_send`. Respects CLI policy lock."
    ),
    annotations=ToolAnnotations(
        title="Manage Ignore List",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def manage_ignore_list(
    action: str,
    category: str = "spaces",
    value: str = "",
    block_send_to_ignored: bool | None = None,
) -> dict[str, Any]:
    """Manage strict ignore rules (while locked, additions work but removals raise PolicyLockedError)."""
    act = action.strip().lower()
    if act == "add":
        return policy.add_ignore(category, value)
    if act == "remove":
        return policy.remove_ignore(category, value, allow_when_locked=False)
    if act == "set_block_send":
        if block_send_to_ignored is None:
            raise ValueError("Provide `block_send_to_ignored=True|False`.")
        return policy.set_block_send_to_ignored(block_send_to_ignored, allow_when_locked=False)
    raise ValueError("Invalid action. Use 'add', 'remove', or 'set_block_send'.")


@mcp.tool(
    title="Manage Redaction Rules",
    description=(
        "Configure text/metadata redaction presets (`ssn`, `credit_card`, `email`, `phone`, `secrets`, "
        "`bank_account`, `ipv4`), custom terms/regexes, and `block_media_on_redacted`. Respects CLI lock."
    ),
    annotations=ToolAnnotations(
        title="Manage Redaction Rules",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def manage_redaction_rules(
    action: str,
    preset: str | None = None,
    term: str | None = None,
    name: str | None = None,
    pattern: str | None = None,
    replacement: str = "[REDACTED]",
    case_sensitive: bool = False,
    whole_word: bool = False,
    enabled: bool | None = None,
) -> dict[str, Any]:
    """Configure redaction rules."""
    act = action.strip().lower()
    if act == "enable_preset":
        if not preset:
            raise ValueError("Provide `preset`.")
        return policy.enable_redaction_preset(preset)
    if act == "disable_preset":
        if not preset:
            raise ValueError("Provide `preset`.")
        return policy.disable_redaction_preset(preset, allow_when_locked=False)
    if act == "add_term":
        if not term:
            raise ValueError("Provide `term`.")
        return policy.add_redaction_term(
            term, replacement=replacement, case_sensitive=case_sensitive, whole_word=whole_word
        )
    if act == "remove_term":
        if not term:
            raise ValueError("Provide `term`.")
        return policy.remove_redaction_term(term, allow_when_locked=False)
    if act == "add_regex":
        if not name or not pattern:
            raise ValueError("Provide `name` and `pattern`.")
        return policy.add_redaction_regex(
            name, pattern, replacement=replacement, case_sensitive=case_sensitive
        )
    if act == "remove_regex":
        if not name:
            raise ValueError("Provide `name`.")
        return policy.remove_redaction_regex(name, allow_when_locked=False)
    if act == "set_enabled":
        if enabled is None:
            raise ValueError("Provide `enabled=True|False`.")
        return policy.set_redaction_enabled(enabled, allow_when_locked=False)
    if act == "set_block_media_on_redacted":
        if enabled is None:
            raise ValueError("Provide `enabled=True|False`.")
        return policy.set_block_media_on_redacted(enabled, allow_when_locked=False)
    raise ValueError(f"Unknown action {action!r}.")


@mcp.tool(
    title="Test Privacy & Redaction",
    description="Preview ignore-list matching and redaction rules against sample text without touching Google Chat.",
    annotations=ToolAnnotations(
        title="Test Privacy & Redaction",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def test_redaction(sample_text: str) -> dict[str, Any]:
    """Dry-run privacy policy matching and redaction on sample text."""
    return policy.test_text(sample_text)


# ----------------------------------------------------------------------
# 7. Watch & Trigger Automation + Scheduled Outbox Queue
# ----------------------------------------------------------------------


@mcp.tool(
    title="Manage Watch Rules",
    description=(
        "Add, list, toggle, or delete declarative Google Chat watch/trigger rules "
        "(events: message_added/edited/deleted/mention_received -> actions: reply, react, sync, "
        "export, webhook, antigravity_task, command). Supports optional `cadence` registration "
        "with roshi-emissary-mcp (https://roshi.emissary.local/) and `auto_star` on the owning "
        "Antigravity conversation (`ConversationService/UpdateConversation`). Outgoing messages "
        "excluded by default to prevent loops."
    ),
    annotations=ToolAnnotations(
        title="Manage Watch Rules",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    ),
)
def manage_watch_rules(
    action: str = "list",
    rule_id: str | None = None,
    name: str | None = None,
    actions: list[dict[str, Any]] | None = None,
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
    """Manage declarative watch & trigger rules (`action='list'|'add'|'toggle'|'delete'`)."""
    act = action.strip().lower()
    if act == "list":
        rules = watcher.list_rules()
        return {"count": len(rules), "rules": rules}
    if act == "add":
        if not name or not actions:
            raise ValueError("action='add' requires `name` and `actions` list.")
        rule = watcher.add_rule(
            name=name,
            actions=actions,
            event_types=event_types,
            account=account,
            space=space,
            thread_id=thread_id,
            sender=sender,
            contains=contains,
            regex=regex,
            has_media=has_media,
            mentions_me=mentions_me,
            include_outgoing=include_outgoing,
            cooldown_seconds=cooldown_seconds,
            enabled=enabled,
            cadence=cadence,
            auto_star=auto_star,
            conversation_id=conversation_id,
            hot_space=hot_space,
        )
        return {"status": "created", "rule": rule}
    if act == "toggle":
        target = rule_id or name
        if not target:
            raise ValueError("action='toggle' requires `rule_id` or `name`.")
        return {"status": "updated", "rule": watcher.toggle_rule(target, enabled)}
    if act == "delete":
        target = rule_id or name
        if not target:
            raise ValueError("action='delete' requires `rule_id` or `name`.")
        return watcher.delete_rule(target)
    raise ValueError("Invalid action. Use 'list', 'add', 'toggle', or 'delete'.")


@mcp.tool(
    title="Manage Google Chat Watcher",
    description=(
        "Control the live background watcher or run fast sidebar unread-first delta probes / "
        "cursor-based checks (`action='status'|'start'|'stop'|'run_once'|'fast_probe'|'check_new'|'reset_cursor'`)."
    ),
    annotations=ToolAnnotations(
        title="Manage Google Chat Watcher",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def manage_chat_watcher(
    action: str = "status",
    account: str | None = None,
    space: str | None = None,
    poll_interval_seconds: float = 15.0,
    sync_first: bool = True,
    fast_probe: bool = False,
    hot_spaces: list[str] | None = None,
    force_all: bool = False,
    dry_run: bool = False,
    since: str | None = None,
) -> dict[str, Any]:
    """Start, stop, inspect, fast-probe, reset cursor, check new messages, or run watch rules once."""
    act = action.strip().lower()
    if act == "status":
        return watcher.status()
    if act == "start":
        return watcher.start(
            poll_interval_seconds=poll_interval_seconds,
            account=account,
            sync_first=sync_first,
            fast_probe=fast_probe,
            hot_spaces=hot_spaces,
        )
    if act == "stop":
        return watcher.stop()
    if act == "fast_probe":
        return watcher.fast_probe(
            account=account,
            hot_spaces=hot_spaces,
            force_all=force_all,
            advance_cursor=False,
        )
    if act == "run_once":
        return watcher.run_once(
            account=account,
            space=space,
            sync_first=sync_first,
            fast_probe=fast_probe,
            hot_spaces=hot_spaces,
            dry_run=dry_run,
        )
    if act == "check_new":
        return watcher.check_new_messages(
            account=account,
            space=space,
            sync_first=sync_first,
            advance_cursor=not dry_run,
        )
    if act == "reset_cursor":
        return watcher.reset_cursor(since=since)
    raise ValueError(
        "Invalid action. Use 'status', 'start', 'stop', 'run_once', 'fast_probe', 'check_new', or 'reset_cursor'."
    )


@mcp.tool(
    title="Manage Scheduled Messages (Outbox)",
    description=(
        "Schedule delayed/future Google Chat messages (`action='schedule'`), list queued messages "
        "(`action='list'`), cancel a pending send (`action='cancel'`), or dispatch due messages (`action='process'`)."
    ),
    annotations=ToolAnnotations(
        title="Manage Scheduled Messages (Outbox)",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    ),
)
def manage_scheduled_messages(
    action: str = "list",
    job_id: str | None = None,
    space: str | None = None,
    webhook: str | None = None,
    text: str = "",
    account: str | None = None,
    thread_name: str | None = None,
    thread_key: str | None = None,
    send_at: str | None = None,
    delay_minutes: float | None = None,
    status_filter: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Manage the local scheduled Google Chat outbox queue."""
    act = action.strip().lower()
    if act == "list":
        jobs = watcher.list_scheduled(status=status_filter)
        return {"count": len(jobs), "jobs": jobs}
    if act == "schedule":
        job = watcher.schedule_message(
            text=text,
            space=space,
            webhook=webhook,
            account=account,
            thread_name=thread_name,
            thread_key=thread_key,
            send_at=send_at,
            delay_minutes=delay_minutes,
        )
        return {"status": "scheduled", "job": job}
    if act == "cancel":
        if not job_id:
            raise ValueError("action='cancel' requires `job_id`.")
        return {"status": "cancelled", "job": watcher.cancel_scheduled(job_id)}
    if act == "process":
        return watcher.process_outbox(dry_run=dry_run)
    raise ValueError("Invalid action. Use 'list', 'schedule', 'cancel', or 'process'.")



@mcp.tool(
    title="Manage Local / Intranet Hosting",
    description=(
        "Inspect or control Roshi's Google Chat MCP Sanctuary Status & Hosting Dashboard "
        "(https://roshi.chat.local/). Defaults strictly to `local_only` (127.0.0.1); "
        "supports opting into `intranet` (LAN) access with mandatory Bearer token authentication "
        "(`rsh_...`, masked preview only — never returns raw tokens) and Server Manager exposure sync."
    ),
    annotations=ToolAnnotations(
        title="Manage Local / Intranet Hosting",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    ),
)
def manage_hosting(
    action: str = "status",
    require_auth: bool = True,
    port: int | None = None,
) -> dict[str, Any]:
    """Manage local-only / intranet (LAN) hosting and Sanctuary Status Dashboard.

    Args:
        action: One of 'status', 'enable_intranet', 'disable_intranet', 'start', 'stop', 'rotate_token'.
        require_auth: Require Bearer token authentication on non-loopback requests in intranet mode (default True).
        port: Optional port override when starting or enabling intranet hosting (default 8788).
    """
    mgr = get_hosting_manager()
    act = action.strip().lower()
    if act == "status":
        return mgr.status()
    if act == "enable_intranet":
        return mgr.enable_intranet(require_auth=require_auth, port=port)
    if act == "disable_intranet":
        return mgr.disable_intranet()
    if act == "start":
        return mgr.start(port=port)
    if act == "stop":
        return mgr.stop()
    if act == "rotate_token":
        return mgr.rotate_token()
    raise ValueError(
        "Invalid action. Use 'status', 'enable_intranet', 'disable_intranet', 'start', 'stop', or 'rotate_token'."
    )


@mcp.tool(
    title="Open Sanctuary Dashboard App",
    description=(
        "Start Roshi's Google Chat Sanctuary Status & Hosting Dashboard (https://roshi.chat.local/) "
        "if not already running and open it on the user's desktop. Prefers the installed local PWA / "
        "Desktop App first, falling back to a standalone chromeless Edge/Chrome desktop window."
    ),
    annotations=ToolAnnotations(
        title="Open Sanctuary Dashboard App",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def open_dashboard(
    prefer_installed: bool = True,
    port: int | None = None,
    browser: str | None = None,
) -> dict[str, Any]:
    """Start the Sanctuary Dashboard server if needed and launch it as a native desktop app window.

    Args:
        prefer_installed: Launch the installed local PWA / desktop app shortcut first when present (default True).
        port: Optional port override for the Sanctuary Dashboard server (default 8788).
        browser: Optional Chromium browser choice ('chrome', 'msedge', 'brave', etc.).
    """
    kwargs: dict[str, Any] = {"prefer_installed": prefer_installed, "port": port}
    if browser:
        kwargs["browser"] = browser
    return open_dashboard_window(**kwargs)


@mcp.tool(
    title="Manage Google Chat Config",
    description=(
        "Inspect or update schema-versioned non-secret runtime settings in <state_dir>/config.json. "
        "Supports actions: 'show' (resolved effective settings + source layer), 'set' (typed value, "
        "or value=None to inherit parent), and 'reset' (clear override to inherit parent). "
        "ROSHI_* environment variables remain top-layer overrides for backward compatibility."
    ),
    annotations=ToolAnnotations(
        title="Manage Google Chat Config",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def manage_config(
    action: str = "show",
    key: str | None = None,
    value: Any = None,
    account: str | None = None,
) -> dict[str, Any]:
    """Read or update schema-versioned layered runtime config (zero secrets)."""
    act = (action or "show").strip().lower()
    cfg_store = ConfigStore(state_dir=store.state_dir)
    try:
        if act == "show":
            return cfg_store.show(account=account)
        if act == "set":
            if not key:
                raise ConfigError("key is required for action='set'")
            return cfg_store.set_value(key, value, account=account)
        if act == "reset":
            if not key:
                raise ConfigError("key is required for action='reset'")
            return cfg_store.set_value(key, None, account=account)
        raise ConfigError(f"Unsupported action {action!r}. Expected 'show', 'set', or 'reset'.")
    except ConfigError as exc:
        return _structured_tool_error(exc, action=act, key=key, account=account)


@mcp.tool(
    title="Open Account Access Setup Window",
    description=(
        "Start Roshi's Google Chat Sanctuary Dashboard if needed and open the single-window "
        "Account Access Setup flow (https://roshi.chat.local/setup) in the user's real desktop "
        "for Zero-GCP Web Sign-In or Workspace OAuth 2.0 setup, with system browser selection."
    ),
    annotations=ToolAnnotations(
        title="Open Account Access Setup Window",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    ),
)
def open_account_setup(
    account: str | None = None,
    reason: str = "",
    port: int | None = None,
    browser: str | None = None,
) -> dict[str, Any]:
    """Launch the single-window Account Access Setup UI at /setup on the user's desktop."""
    import urllib.parse

    qs: dict[str, str] = {}
    if reason:
        qs["reason"] = reason.strip()
    if account:
        qs["account"] = account.strip()
    start_path = "/setup" + (f"?{urllib.parse.urlencode(qs)}" if qs else "")
    return open_dashboard_window(
        start_path=start_path,
        prefer_installed=False,
        port=port,
        browser=browser,
    )


# Roshi / TWiN ecosystem auto-registration (non-blocking; no-op if roshi-server-manager-mcp not installed)
def _register_roshi_ecosystem() -> None:
    try:
        from .roshi_ecosystem import register_async

        cfg = get_hosting_manager().load_config()
        register_async(
            server_id='roshi-google-chat-mcp',
            name="Roshi's Google Chat MCP",
            blurb='Read, search, thread, vault, watch, redact, and send across Google Chat with SHA-256 FTS5 archive.',
            local_hostname='roshi.chat.local',
            port=cfg.port,
            bind_host=cfg.bind_host,
            expected_exposure=cfg.mode,
            category='mcp',
            avatar_preset='mcp-bridge',
            health_url='https://roshi.chat.local/api/v1/health',
        )
    except Exception:
        pass

def main() -> None:
    try:
        from .process_identity import apply_current_process_identity
        apply_current_process_identity("roshi-google-chat-mcp", "Roshi's Google Chat MCP")
    except Exception:
        pass
    _register_roshi_ecosystem()
    """Run Roshi's Google Chat MCP over stdio."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
