"""Multi-account authentication and private Incoming Webhook registry for Roshi's Google Chat MCP.

Supports three account modes under one unified store:
1. `oauth` — Official Google Chat REST API v1 (Workspace User OAuth 2.0 loopback flow + auto-refresh)
2. `service_account` — Google Chat App / Workspace Service Account RS256 JWT (with optional subject delegation)
3. `web` — Zero-GCP Google Chat Web Session (`chat.google.com/u/{authuser}`) via persistent Chrome/Edge profile

SECURITY CONTRACT:
- Never return OAuth access/refresh tokens, client secrets, service-account private keys,
  browser session cookies (`SAPISID`, `SID`, `OSID`), or Incoming Webhook secret tokens in tool outputs.
- All credentials live privately in `~/.roshi-google-chat-mcp/` (mode 0600 on POSIX).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import http.server
import json
import os
import re
import secrets
import shutil
import threading
import time
import urllib.parse
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from .policy import DEFAULT_STATE_DIR

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
CHAT_WEB_ORIGIN = "https://chat.google.com"

DEFAULT_OAUTH_SCOPES = [
    "https://www.googleapis.com/auth/chat.spaces",
    "https://www.googleapis.com/auth/chat.messages",
    "https://www.googleapis.com/auth/chat.memberships.readonly",
    "https://www.googleapis.com/auth/chat.users.readstate",
    "https://www.googleapis.com/auth/userinfo.email",
]

DEFAULT_BOT_SCOPES = [
    "https://www.googleapis.com/auth/chat.bot",
]

SAPISID_COOKIE_NAMES = ("SAPISID", "__Secure-3PAPISID", "__Secure-1PAPISID")


def slugify_account(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "").strip().lower()).strip("_.")
    return slug or "default"


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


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


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def detect_system_browser_channel() -> tuple[str | None, str | None]:
    """Detect installed Chrome or Edge so Playwright doesn't require a large download."""
    candidates: list[tuple[str, list[str]]] = [
        (
            "chrome",
            [
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                str(Path.home() / r"AppData\Local\Google\Chrome\Application\chrome.exe"),
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/usr/bin/google-chrome",
                "/usr/bin/google-chrome-stable",
            ],
        ),
        (
            "msedge",
            [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                "/usr/bin/microsoft-edge",
            ],
        ),
    ]
    for channel, paths in candidates:
        for p in paths:
            if Path(p).exists():
                return channel, p
    for cmd, channel in (("google-chrome", "chrome"), ("chrome", "chrome"), ("msedge", "msedge")):
        found = shutil.which(cmd)
        if found:
            return channel, found
    return None, None


def mask_webhook_url(url: str) -> str:
    """Mask secret `key=` and `token=` query params while preserving host and space path."""
    try:
        parsed = urllib.parse.urlsplit(url)
        q = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        masked_parts = [
            f"{urllib.parse.quote_plus(k)}=***"
            if k.lower() in ("key", "token", "secret")
            else urllib.parse.urlencode([(k, v)])
            for k, v in q
        ]
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, "&".join(masked_parts), "")
        )
    except Exception:
        return "<masked-webhook-url>"


@dataclass
class AccountProfile:
    alias: str
    mode: str = "oauth"  # 'oauth' | 'service_account' | 'web'
    email: str = ""
    authuser: int = 0
    scopes: list[str] = field(default_factory=lambda: list(DEFAULT_OAUTH_SCOPES))
    subject: str = ""  # Optional Workspace delegation email for service_account
    credentials_file: str = ""
    token_file: str = ""
    profile_dir: str = ""
    cookies_file: str = ""
    last_verified_at: str = ""
    last_sync_at: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def safe_dict(self) -> dict[str, Any]:
        """Return account metadata safe to display (zero secrets)."""
        return {
            "alias": self.alias,
            "mode": self.mode,
            "email": self.email,
            "authuser": self.authuser,
            "scopes": list(self.scopes),
            "subject": self.subject,
            "has_credentials": bool(self.credentials_file and Path(self.credentials_file).exists()),
            "has_token": bool(self.token_file and Path(self.token_file).exists()),
            "has_cookies": bool(self.cookies_file and Path(self.cookies_file).exists()),
            "has_browser_profile": bool(self.profile_dir and Path(self.profile_dir).exists()),
            "last_verified_at": self.last_verified_at,
            "last_sync_at": self.last_sync_at,
        }


class AccountStore:
    """Manages multi-account Google Chat profiles, OAuth tokens, and web profiles."""

    def __init__(self, state_dir: Path | str | None = None) -> None:
        env_dir = os.environ.get("ROSHI_GCHAT_STATE_DIR")
        self.state_dir = (
            Path(state_dir) if state_dir else (Path(env_dir) if env_dir else DEFAULT_STATE_DIR)
        )
        self.accounts_file = self.state_dir / "accounts.json"
        self.accounts_dir = self.state_dir / "accounts"
        self.webhooks_file = self.state_dir / "webhooks.json"

    def _load_raw(self) -> dict[str, Any]:
        if self.accounts_file.exists():
            try:
                data = json.loads(self.accounts_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {"default_account": None, "accounts": {}}

    def _save_raw(self, data: dict[str, Any]) -> None:
        _atomic_write_json(self.accounts_file, data)

    def list_accounts(self) -> list[AccountProfile]:
        raw = self._load_raw()
        out: list[AccountProfile] = []
        for alias, info in raw.get("accounts", {}).items():
            if isinstance(info, dict):
                out.append(self._from_dict(alias, info))
        return out

    def get_default_alias(self) -> str | None:
        raw = self._load_raw()
        default = raw.get("default_account")
        if default and default in raw.get("accounts", {}):
            return str(default)
        keys = list(raw.get("accounts", {}).keys())
        return keys[0] if keys else None

    def set_default_account(self, account: str) -> AccountProfile:
        prof = self.get_account(account)
        raw = self._load_raw()
        raw["default_account"] = prof.alias
        self._save_raw(raw)
        return prof

    def get_account(self, account: str | None = None) -> AccountProfile:
        raw = self._load_raw()
        accounts = raw.get("accounts", {})
        if not accounts:
            raise LookupError(
                "No Google Chat accounts are connected yet. Call `connect_account(...)` "
                "(mode='web' for zero-GCP login or mode='oauth' for Workspace REST API v1)."
            )
        target = account.strip() if account else self.get_default_alias()
        if not target:
            raise LookupError("No default Google Chat account configured.")
        low = target.lower()
        for alias, info in accounts.items():
            if alias.lower() == low or str(info.get("email", "")).lower() == low:
                return self._from_dict(alias, info)
        slug = slugify_account(target)
        if slug in accounts:
            return self._from_dict(slug, accounts[slug])
        available = [f"{a} ({i.get('mode')}: {i.get('email', '')})" for a, i in accounts.items()]
        raise LookupError(f"Unknown account {account!r}. Connected accounts: {available}")

    def upsert_account(self, profile: AccountProfile, *, make_default: bool = False) -> AccountProfile:
        raw = self._load_raw()
        accounts = raw.setdefault("accounts", {})
        slug = slugify_account(profile.alias)
        acct_dir = self.accounts_dir / slug
        acct_dir.mkdir(parents=True, exist_ok=True)
        if not profile.profile_dir:
            profile.profile_dir = str(acct_dir / "browser_profile")
        if not profile.cookies_file:
            profile.cookies_file = str(acct_dir / "cookies.json")
        if not profile.token_file:
            profile.token_file = str(acct_dir / "token.json")
        accounts[slug] = {
            "alias": slug,
            "mode": profile.mode,
            "email": profile.email,
            "authuser": int(profile.authuser),
            "scopes": list(profile.scopes),
            "subject": profile.subject,
            "credentials_file": profile.credentials_file,
            "token_file": profile.token_file,
            "profile_dir": profile.profile_dir,
            "cookies_file": profile.cookies_file,
            "last_verified_at": profile.last_verified_at,
            "last_sync_at": profile.last_sync_at,
            "extra": profile.extra,
        }
        if make_default or not raw.get("default_account"):
            raw["default_account"] = slug
        self._save_raw(raw)
        profile.alias = slug
        return profile

    def remove_account(self, account: str) -> dict[str, Any]:
        prof = self.get_account(account)
        raw = self._load_raw()
        raw.get("accounts", {}).pop(prof.alias, None)
        if raw.get("default_account") == prof.alias:
            remaining = list(raw.get("accounts", {}).keys())
            raw["default_account"] = remaining[0] if remaining else None
        self._save_raw(raw)
        return {"removed": prof.alias, "remaining_accounts": list(raw.get("accounts", {}).keys())}

    def save_token(self, profile: AccountProfile, token_data: dict[str, Any]) -> Path:
        path = Path(profile.token_file)
        _atomic_write_json(path, token_data)
        return path

    def load_token(self, profile: AccountProfile) -> dict[str, Any]:
        path = Path(profile.token_file)
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def save_cookies(self, profile: AccountProfile, cookies: list[dict[str, Any]]) -> Path:
        path = Path(profile.cookies_file)
        _atomic_write_json(path, cookies)
        return path

    def load_cookies_list(self, profile: AccountProfile) -> list[dict[str, Any]]:
        path = Path(profile.cookies_file)
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _from_dict(self, alias: str, info: dict[str, Any]) -> AccountProfile:
        return AccountProfile(
            alias=alias,
            mode=str(info.get("mode", "oauth") or "oauth"),
            email=str(info.get("email", "")),
            authuser=int(info.get("authuser", 0) or 0),
            scopes=list(info.get("scopes") or DEFAULT_OAUTH_SCOPES),
            subject=str(info.get("subject", "")),
            credentials_file=str(info.get("credentials_file", "")),
            token_file=str(info.get("token_file", "")),
            profile_dir=str(info.get("profile_dir", "")),
            cookies_file=str(info.get("cookies_file", "")),
            last_verified_at=str(info.get("last_verified_at", "")),
            last_sync_at=str(info.get("last_sync_at", "")),
            extra=dict(info.get("extra", {})) if isinstance(info.get("extra"), dict) else {},
        )

    # ------------------------------------------------------------------
    # Named Incoming Webhooks Registry
    # ------------------------------------------------------------------

    def _load_webhooks_raw(self) -> dict[str, dict[str, Any]]:
        if not self.webhooks_file.exists():
            return {}
        try:
            data = json.loads(self.webhooks_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_webhooks_raw(self, data: dict[str, dict[str, Any]]) -> None:
        _atomic_write_json(self.webhooks_file, data)

    def add_webhook(self, name: str, url: str, description: str = "") -> dict[str, Any]:
        slug = slugify_account(name)
        cleaned = url.strip()
        if not cleaned.startswith("https://"):
            raise ValueError("Webhook URL must start with https://")
        hooks = self._load_webhooks_raw()
        hooks[slug] = {
            "name": slug,
            "url": cleaned,
            "description": description.strip(),
            "added_at": _now_iso(),
        }
        self._save_webhooks_raw(hooks)
        return {
            "name": slug,
            "masked_url": mask_webhook_url(cleaned),
            "description": description.strip(),
            "added_at": hooks[slug]["added_at"],
        }

    def list_webhooks(self) -> list[dict[str, Any]]:
        hooks = self._load_webhooks_raw()
        return [
            {
                "name": name,
                "masked_url": mask_webhook_url(str(info.get("url", ""))),
                "description": str(info.get("description", "")),
                "added_at": str(info.get("added_at", "")),
            }
            for name, info in hooks.items()
            if isinstance(info, dict)
        ]

    def get_webhook_url(self, name_or_url: str) -> tuple[str, str]:
        cleaned = name_or_url.strip()
        if cleaned.startswith("https://"):
            return ("inline", cleaned)
        hooks = self._load_webhooks_raw()
        slug = slugify_account(cleaned)
        if slug in hooks and hooks[slug].get("url"):
            return (slug, str(hooks[slug]["url"]))
        raise LookupError(
            f"Unknown webhook {name_or_url!r}. Registered webhooks: {sorted(hooks.keys())}"
        )

    def remove_webhook(self, name: str) -> dict[str, Any]:
        hooks = self._load_webhooks_raw()
        slug = slugify_account(name)
        if slug not in hooks:
            raise LookupError(f"Webhook {name!r} not found.")
        hooks.pop(slug)
        self._save_webhooks_raw(hooks)
        return {"removed": slug, "remaining": sorted(hooks.keys())}


# ----------------------------------------------------------------------
# OAuth 2.0 User Credentials + Service Account JWT + Web Session Login
# ----------------------------------------------------------------------


def _load_oauth_client_config(credentials_path: Path) -> dict[str, str]:
    raw = json.loads(credentials_path.read_text(encoding="utf-8"))
    block = raw.get("installed") or raw.get("web") or raw
    client_id = str(block.get("client_id", "")).strip()
    client_secret = str(block.get("client_secret", "")).strip()
    token_uri = str(block.get("token_uri", GOOGLE_TOKEN_URL)).strip() or GOOGLE_TOKEN_URL
    if not client_id:
        raise ValueError(f"OAuth credentials file {credentials_path} is missing 'client_id'.")
    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "token_uri": token_uri,
    }


def _fetch_userinfo_email(access_token: str, timeout: float = 15.0) -> str:
    try:
        with httpx.Client(timeout=timeout) as client:
            r = client.get(
                "https://www.googleapis.com/oauth2/v2/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if r.status_code == 200:
                return str(r.json().get("email", ""))
    except Exception:
        pass
    return ""


def oauth_login_loopback(
    store: AccountStore,
    *,
    credentials_path: str | Path,
    alias: str | None = None,
    scopes: list[str] | None = None,
    port: int = 0,
    timeout_seconds: int = 180,
    make_default: bool = False,
) -> dict[str, Any]:
    """Run an OAuth 2.0 loopback browser flow with PKCE and store credentials privately."""
    src_cred = Path(credentials_path).expanduser().resolve()
    if not src_cred.exists():
        raise FileNotFoundError(f"OAuth credentials file not found: {src_cred}")
    cfg = _load_oauth_client_config(src_cred)
    use_scopes = list(scopes or DEFAULT_OAUTH_SCOPES)

    state_token = secrets.token_urlsafe(24)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = _b64url(hashlib.sha256(code_verifier.encode("ascii")).digest())

    result: dict[str, Any] = {}
    done = threading.Event()

    class _CallbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if qs.get("state", [""])[0] != state_token:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"Invalid OAuth state parameter.")
                return
            if "error" in qs:
                result["error"] = qs["error"][0]
            elif "code" in qs:
                result["code"] = qs["code"][0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b"<html><body style='font-family:sans-serif;background:#060a12;color:#f3f6fb;padding:40px;'>"
                b"<h2>Roshi's Google Chat MCP Connected</h2>"
                b"<p>You may close this tab and return to your AI assistant.</p></body></html>"
            )
            done.set()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    httpd = http.server.HTTPServer(("127.0.0.1", int(port)), _CallbackHandler)
    actual_port = httpd.server_address[1]
    redirect_uri = f"http://127.0.0.1:{actual_port}/callback"

    server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    server_thread.start()
    try:
        auth_params = {
            "client_id": cfg["client_id"],
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(use_scopes),
            "access_type": "offline",
            "prompt": "consent",
            "state": state_token,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        auth_url = f"{GOOGLE_AUTH_URL}?{urllib.parse.urlencode(auth_params)}"
        webbrowser.open(auth_url)

        if not done.wait(timeout=max(15, int(timeout_seconds))):
            raise TimeoutError(
                f"OAuth sign-in did not complete within {timeout_seconds}s. Open URL manually: {auth_url}"
            )
        if result.get("error"):
            raise PermissionError(f"Google OAuth authorization declined: {result['error']}")
        code = result.get("code")
        if not code:
            raise PermissionError("OAuth callback did not include an authorization code.")
    finally:
        httpd.shutdown()
        httpd.server_close()

    token_payload = {
        "client_id": cfg["client_id"],
        "client_secret": cfg["client_secret"],
        "code": code,
        "code_verifier": code_verifier,
        "grant_type": "authorization_code",
        "redirect_uri": redirect_uri,
    }
    with httpx.Client(timeout=30.0) as client:
        resp = client.post(cfg["token_uri"], data=token_payload)
        resp.raise_for_status()
        tok = resp.json()

    access_token = str(tok.get("access_token", ""))
    expires_in = int(tok.get("expires_in", 3600) or 3600)
    tok["expires_at"] = int(time.time()) + expires_in - 60
    tok["token_uri"] = cfg["token_uri"]

    email = _fetch_userinfo_email(access_token)
    final_alias = slugify_account(alias or email or "workspace")
    acct_dir = store.accounts_dir / final_alias
    acct_dir.mkdir(parents=True, exist_ok=True)
    saved_cred = acct_dir / "credentials.json"
    shutil.copy2(src_cred, saved_cred)
    if os.name != "nt":
        try:
            os.chmod(saved_cred, 0o600)
        except OSError:
            pass

    profile = AccountProfile(
        alias=final_alias,
        mode="oauth",
        email=email,
        scopes=use_scopes,
        credentials_file=str(saved_cred),
        token_file=str(acct_dir / "token.json"),
        last_verified_at=_now_iso(),
    )
    profile = store.upsert_account(profile, make_default=make_default)
    store.save_token(profile, tok)
    return {"status": "connected", "mode": "oauth", "account": profile.safe_dict()}


def connect_service_account(
    store: AccountStore,
    *,
    service_account_path: str | Path,
    alias: str | None = None,
    subject: str = "",
    scopes: list[str] | None = None,
    make_default: bool = False,
) -> dict[str, Any]:
    """Register a Google Service Account / Chat App JSON key for REST API v1."""
    src = Path(service_account_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"Service account JSON not found: {src}")
    data = json.loads(src.read_text(encoding="utf-8"))
    if not data.get("client_email") or not data.get("private_key"):
        raise ValueError("Invalid service account JSON: missing 'client_email' or 'private_key'.")

    email = subject.strip() or str(data["client_email"])
    use_scopes = list(scopes or (DEFAULT_OAUTH_SCOPES if subject.strip() else DEFAULT_BOT_SCOPES))
    final_alias = slugify_account(alias or email)
    acct_dir = store.accounts_dir / final_alias
    acct_dir.mkdir(parents=True, exist_ok=True)
    dst = acct_dir / "service_account.json"
    shutil.copy2(src, dst)
    if os.name != "nt":
        try:
            os.chmod(dst, 0o600)
        except OSError:
            pass

    profile = AccountProfile(
        alias=final_alias,
        mode="service_account",
        email=email,
        subject=subject.strip(),
        scopes=use_scopes,
        credentials_file=str(dst),
        token_file=str(acct_dir / "token.json"),
        last_verified_at=_now_iso(),
    )
    profile = store.upsert_account(profile, make_default=make_default)
    return {"status": "connected", "mode": "service_account", "account": profile.safe_dict()}


def get_valid_bearer_token(store: AccountStore, profile: AccountProfile) -> str:
    """Return a valid OAuth 2.0 Bearer access token, refreshing automatically when needed."""
    tok = store.load_token(profile)
    now = int(time.time())
    if tok.get("access_token") and int(tok.get("expires_at", 0) or 0) > now + 30:
        return str(tok["access_token"])

    if profile.mode == "service_account":
        return _mint_service_account_token(store, profile)

    if profile.mode == "oauth":
        refresh_token = str(tok.get("refresh_token", "")).strip()
        if not refresh_token:
            raise PermissionError(
                f"OAuth token for account {profile.alias!r} expired and has no refresh_token. "
                "Re-run `connect_account(..., mode='oauth')`."
            )
        cfg = _load_oauth_client_config(Path(profile.credentials_file))
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(
                cfg["token_uri"],
                data={
                    "client_id": cfg["client_id"],
                    "client_secret": cfg["client_secret"],
                    "refresh_token": refresh_token,
                    "grant_type": "refresh_token",
                },
            )
            resp.raise_for_status()
            refreshed = resp.json()
        tok["access_token"] = refreshed["access_token"]
        tok["expires_at"] = now + int(refreshed.get("expires_in", 3600) or 3600) - 60
        if refreshed.get("refresh_token"):
            tok["refresh_token"] = refreshed["refresh_token"]
        store.save_token(profile, tok)
        return str(tok["access_token"])

    raise ValueError(f"Account {profile.alias!r} is in mode {profile.mode!r}, which does not use Bearer tokens.")


def _mint_service_account_token(store: AccountStore, profile: AccountProfile) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    sa = json.loads(Path(profile.credentials_file).read_text(encoding="utf-8"))
    now = int(time.time())
    token_uri = str(sa.get("token_uri") or GOOGLE_TOKEN_URL)
    header = {"alg": "RS256", "typ": "JWT"}
    if sa.get("private_key_id"):
        header["kid"] = sa["private_key_id"]
    claims: dict[str, Any] = {
        "iss": sa["client_email"],
        "scope": " ".join(profile.scopes or DEFAULT_BOT_SCOPES),
        "aud": token_uri,
        "iat": now,
        "exp": now + 3600,
    }
    if profile.subject:
        claims["sub"] = profile.subject

    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
    ).encode("ascii")
    private_key = serialization.load_pem_private_key(
        sa["private_key"].encode("utf-8"), password=None
    )
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    assertion = f"{signing_input.decode('ascii')}.{_b64url(signature)}"

    with httpx.Client(timeout=20.0) as client:
        resp = client.post(
            token_uri,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            },
        )
        resp.raise_for_status()
        tok = resp.json()

    tok["expires_at"] = now + int(tok.get("expires_in", 3600) or 3600) - 60
    store.save_token(profile, tok)
    return str(tok["access_token"])


def browser_login_web_session(
    store: AccountStore,
    *,
    alias: str | None = None,
    authuser: int = 0,
    headless: bool = False,
    timeout_seconds: int = 180,
    make_default: bool = False,
) -> dict[str, Any]:
    """Launch isolated Chrome/Edge profile to sign into chat.google.com (works on personal Gmail & Workspace)."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is not installed. Install with `pip install playwright`."
        ) from exc

    channel, browser_path = detect_system_browser_channel()
    slug = slugify_account(alias or f"web_{authuser}")
    acct_dir = store.accounts_dir / slug
    profile_dir = acct_dir / "browser_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)

    target_url = f"{CHAT_WEB_ORIGIN}/u/{int(authuser)}/"
    captured_cookies: list[dict[str, Any]] = []
    detected_email = ""

    with sync_playwright() as p:
        launch_kwargs: dict[str, Any] = {
            "user_data_dir": str(profile_dir),
            "headless": headless,
            "args": ["--disable-blink-features=AutomationControlled"],
        }
        if channel:
            launch_kwargs["channel"] = channel
        try:
            context = p.chromium.launch_persistent_context(**launch_kwargs)
        except Exception:
            launch_kwargs.pop("channel", None)
            context = p.chromium.launch_persistent_context(**launch_kwargs)

        try:
            page = context.pages[0] if context.pages else context.new_page()
            page.goto(target_url, wait_until="domcontentloaded", timeout=35_000)

            deadline = time.time() + max(12, int(timeout_seconds))
            while time.time() < deadline:
                cur_url = page.url or ""
                cookies = context.cookies(["https://chat.google.com", "https://mail.google.com", "https://google.com"])
                cmap = {c["name"]: c["value"] for c in cookies if c.get("name")}
                if (
                    ("chat.google.com" in cur_url or "mail.google.com/chat" in cur_url)
                    and "accounts.google.com" not in cur_url
                    and any(k in cmap for k in SAPISID_COOKIE_NAMES)
                ):
                    try:
                        email_guess = page.evaluate(
                            """() => {
                                const btn = document.querySelector('a[aria-label*="@"], button[aria-label*="@"]');
                                if (btn) {
                                    const m = (btn.getAttribute('aria-label') || '').match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}/);
                                    if (m) return m[0];
                                }
                                return '';
                            }"""
                        )
                        if isinstance(email_guess, str) and email_guess:
                            detected_email = email_guess
                    except Exception:
                        pass
                    captured_cookies = cookies
                    break
                page.wait_for_timeout(1500)
                if headless and (deadline - time.time()) > 15:
                    deadline = time.time() + 12
        finally:
            context.close()

    if not captured_cookies:
        mode_note = "headless refresh" if headless else "interactive sign-in"
        raise TimeoutError(
            f"Google Chat web {mode_note} did not yield an authenticated session within {timeout_seconds}s. "
            f"Call `connect_account(alias={slug!r}, mode='web', headless=False)` to sign in."
        )

    final_alias = slugify_account(alias or detected_email or slug)
    profile = AccountProfile(
        alias=final_alias,
        mode="web",
        email=detected_email,
        authuser=int(authuser),
        profile_dir=str(profile_dir),
        cookies_file=str(store.accounts_dir / final_alias / "cookies.json"),
        last_verified_at=_now_iso(),
    )
    profile = store.upsert_account(profile, make_default=make_default)
    store.save_cookies(profile, captured_cookies)

    return {
        "status": "connected",
        "mode": "web",
        "browser_channel": channel or "playwright-chromium",
        "browser_path": browser_path or "",
        "account": profile.safe_dict(),
    }
