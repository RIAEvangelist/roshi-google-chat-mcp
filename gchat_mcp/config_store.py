"""Lightweight schema-versioned config store & crash-safe atomic JSON I/O for Roshi's Google Chat MCP.

Design goals (featherweight & 6GB-system safe):
- Pure Python stdlib, zero background threads, zero daemons, zero subprocesses.
- Cross-platform crash-safe atomic JSON writes (`O_CREAT | O_EXCL` unique temp file + `os.fsync`
  + `os.replace`) with symlink refusal and Windows reserved device-name guards.
- 4-layer config precedence (lowest -> highest):
    1. `default`   — built-in safe defaults
    2. `workspace` — `<state_dir>/config.json` `"defaults"` overrides
    3. `account`   — `<state_dir>/config.json` `"accounts"[alias]` overrides (`null` inherits parent)
    4. `env`       — `ROSHI_*` / `AGY_ACCOUNT` environment variables (top-layer backward compatibility)
- Zero secrets: refuses secret-like keys (`token`, `secret`, `password`, `cookie`, `key`).
"""

from __future__ import annotations

import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

CONFIG_SCHEMA_VERSION = 1
CONFIG_FILENAME = "config.json"
DEFAULT_STATE_DIR = Path(
    os.environ.get("ROSHI_GCHAT_STATE_DIR") or (Path.home() / ".roshi-google-chat-mcp")
)

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_SECRET_KEY_PATTERN = re.compile(
    r"(token|secret|password|passwd|cookie|credential|private_key|api_key)",
    re.IGNORECASE,
)

_TRUE_TOKENS = frozenset({"1", "true", "yes", "on"})
_FALSE_TOKENS = frozenset({"0", "false", "no", "off"})

# Declarative schema for non-secret runtime settings.
CONFIG_SCHEMA: dict[str, dict[str, Any]] = {
    "allow_focus_steal": {
        "type": "bool",
        "default": False,
        "env": ("ROSHI_GCHAT_ALLOW_FOCUS_STEAL",),
        "description": "Allow background Google Chat browser automation to activate/focus Chrome tabs.",
    },
    "allow_cdp_fallback": {
        "type": "bool",
        "default": False,
        "env": ("ROSHI_ALLOW_CDP_FALLBACK",),
        "description": "Allow fallback to raw Chrome CDP remote debugging when TWiN's Bridge is unavailable.",
    },
    "cdp_idle_detach_sec": {
        "type": "float",
        "default": 20.0,
        "min": 1.0,
        "max": 3600.0,
        "env": ("ROSHI_CDP_IDLE_DETACH_SEC",),
        "description": "Idle seconds before auto-detaching a live Playwright CDP session.",
    },
    "sync_max_messages": {
        "type": "int",
        "default": 250,
        "min": 1,
        "max": 5000,
        "env": ("ROSHI_GCHAT_SYNC_MAX_MESSAGES",),
        "description": "Default maximum messages pulled per space during sync.",
    },
    "preferred_browser": {
        "type": "optional_str",
        "default": None,
        "env": (),
        "description": "Preferred browser channel/ID (e.g. chrome, msedge, brave, auto).",
    },
    "default_account": {
        "type": "optional_str",
        "default": None,
        "env": ("ROSHI_ACCOUNT", "AGY_ACCOUNT"),
        "description": "Default Google Chat account alias when not explicitly supplied.",
    },
}


class ConfigError(ValueError):
    """Raised on invalid config keys, values, or unsafe paths."""


class ConfigSchemaError(ConfigError):
    """Raised when a persisted config file has an unsupported or malformed schema."""


def resolve_state_dir(state_dir: Path | str | None = None) -> Path:
    """Resolve the active state directory dynamically (honoring ROSHI_GCHAT_STATE_DIR)."""
    if state_dir is not None:
        return Path(state_dir).expanduser()
    env_dir = (os.environ.get("ROSHI_GCHAT_STATE_DIR") or "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return DEFAULT_STATE_DIR


def _is_windows_reserved_component(component: str) -> bool:
    if not component or component in (".", ".."):
        return False
    if component.endswith(".") or component.endswith(" "):
        return True
    stem = component.split(".", 1)[0].strip().upper()
    return stem in _WINDOWS_RESERVED_NAMES


def validate_safe_write_path(path: Path | str, *, root: Path | str | None = None) -> Path:
    """Validate that `path` is safe to write across Windows, macOS, and Linux.

    Refuses:
    - Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1-9`, `LPT1-9`)
      and components with trailing dots/spaces.
    - Existing symlinks at `path` itself (and any symlinked subdirectories under `root`).
    - Path escapes outside `root` when `root` is provided.
    """
    target = Path(path).expanduser()

    # Check the target filename (and relative path components when root is given).
    if _is_windows_reserved_component(target.name):
        raise ConfigError(f"Refusing unsafe Windows reserved or trailing-dot filename: {target.name!r}")

    if os.path.islink(target):
        raise ConfigError(f"Refusing to write through symlink target: {target}")

    if root is not None:
        root_path = Path(root).expanduser().resolve()
        try:
            rel = target.resolve(strict=False).relative_to(root_path)
        except ValueError as exc:
            raise ConfigError(f"Refusing path outside allowed root {root_path}: {target}") from exc

        cur = root_path
        for part in rel.parts:
            if _is_windows_reserved_component(part):
                raise ConfigError(f"Refusing unsafe Windows reserved path segment: {part!r}")
            cur = cur / part
            if os.path.islink(cur):
                raise ConfigError(f"Refusing to traverse symlink inside state root: {cur}")

    return target


def atomic_write_json(
    path: Path | str,
    data: Any,
    *,
    indent: int = 2,
    ensure_ascii: bool = False,
    mode: int = 0o600,
    root: Path | str | None = None,
) -> Path:
    """Crash-safe atomic JSON write: O_CREAT|O_EXCL unique temp + fsync + os.replace.

    Safe under concurrent writers (unique UUID temp filename opened with O_EXCL),
    power loss / abrupt process kills (`os.fsync` before replace), and symlink or
    Windows reserved-name attacks.
    """
    target = validate_safe_write_path(path, root=root)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload_bytes = (json.dumps(data, indent=indent, ensure_ascii=ensure_ascii) + "\n").encode("utf-8")

    tmp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY

    fd = os.open(str(tmp), flags, mode)
    try:
        try:
            view = memoryview(payload_bytes)
            written = 0
            while written < len(payload_bytes):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(f"Short write while writing {tmp}")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)

        if os.name != "nt":
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass

        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    if os.name != "nt":
        try:
            os.chmod(target, mode)
        except OSError:
            pass
    return target


def read_json_file(path: Path | str) -> Any:
    """Read a UTF-8 JSON file, transparently stripping any UTF-8 BOM."""
    raw = Path(path).read_text(encoding="utf-8")
    if raw.startswith("\ufeff"):
        raw = raw[1:]
    return json.loads(raw)


def _validate_account_key(account: str) -> str:
    cleaned = str(account or "").strip()
    if not cleaned:
        raise ConfigError("Account key must be a non-empty string.")
    if any(sep in cleaned for sep in ("/", "\\", "\x00")) or cleaned in (".", "..") or ".." in cleaned:
        raise ConfigError(f"Unsafe account key: {account!r}")
    if _is_windows_reserved_component(cleaned):
        raise ConfigError(f"Reserved Windows name cannot be used as account key: {account!r}")
    return cleaned


def _parse_bool(value: Any, *, key: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in _TRUE_TOKENS:
            return True
        if low in _FALSE_TOKENS:
            return False
    raise ConfigError(f"Config key {key!r} expects a boolean (true/false), got {value!r}")


def _coerce_value(key: str, value: Any) -> Any:
    if _SECRET_KEY_PATTERN.search(key):
        raise ConfigError(f"Refusing secret-like key in non-secret config store: {key!r}")
    spec = CONFIG_SCHEMA.get(key)
    if spec is None:
        allowed = ", ".join(sorted(CONFIG_SCHEMA))
        raise ConfigError(f"Unknown config key {key!r}. Allowed keys: {allowed}")
    if value is None:
        return None

    kind = spec["type"]
    if kind == "bool":
        return _parse_bool(value, key=key)
    if kind == "int":
        if isinstance(value, bool):
            raise ConfigError(f"Config key {key!r} expects an integer, got boolean {value!r}")
        try:
            parsed = int(value)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Config key {key!r} expects an integer, got {value!r}") from exc
        if "min" in spec and parsed < spec["min"]:
            raise ConfigError(f"Config key {key!r} must be >= {spec['min']}, got {parsed}")
        if "max" in spec and parsed > spec["max"]:
            raise ConfigError(f"Config key {key!r} must be <= {spec['max']}, got {parsed}")
        return parsed
    if kind == "float":
        if isinstance(value, bool):
            raise ConfigError(f"Config key {key!r} expects a number, got boolean {value!r}")
        try:
            parsed_f = float(value)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Config key {key!r} expects a number, got {value!r}") from exc
        if "min" in spec and parsed_f < spec["min"]:
            raise ConfigError(f"Config key {key!r} must be >= {spec['min']}, got {parsed_f}")
        if "max" in spec and parsed_f > spec["max"]:
            raise ConfigError(f"Config key {key!r} must be <= {spec['max']}, got {parsed_f}")
        return parsed_f
    if kind == "optional_str":
        if not isinstance(value, str):
            raise ConfigError(f"Config key {key!r} expects a string or null, got {type(value).__name__}")
        cleaned = value.strip()
        return cleaned or None
    raise ConfigError(f"Unsupported schema type {kind!r} for key {key!r}")


def _read_env_override(key: str) -> tuple[bool, Any]:
    spec = CONFIG_SCHEMA[key]
    for env_name in spec.get("env", ()):
        raw = os.environ.get(env_name)
        if raw is None or not raw.strip():
            continue
        try:
            return True, _coerce_value(key, raw.strip())
        except ConfigError:
            # Preserve existing lenient behavior if an unrelated/malformed env var is present.
            continue
    return False, None


class ConfigStore:
    """Schema-versioned, layered non-secret configuration store (`<state_dir>/config.json`)."""

    def __init__(self, state_dir: Path | str | None = None) -> None:
        self.state_dir = resolve_state_dir(state_dir)
        self.path = self.state_dir / CONFIG_FILENAME

    def _empty_doc(self) -> dict[str, Any]:
        return {
            "schemaVersion": CONFIG_SCHEMA_VERSION,
            "defaults": {},
            "accounts": {},
        }

    def load_raw(self) -> dict[str, Any]:
        """Load `<state_dir>/config.json` without creating or modifying files on disk."""
        if not self.path.exists():
            return self._empty_doc()
        if os.path.islink(self.path):
            raise ConfigSchemaError(f"Refusing to read symlinked config file: {self.path}")
        try:
            data = read_json_file(self.path)
        except json.JSONDecodeError as exc:
            raise ConfigSchemaError(f"Malformed JSON in {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigSchemaError(f"Config file {self.path} must contain a JSON object.")

        version = data.get("schemaVersion", 1)
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise ConfigSchemaError(f"Invalid schemaVersion {version!r} in {self.path}")
        if version > CONFIG_SCHEMA_VERSION:
            raise ConfigSchemaError(
                f"Config file {self.path} uses schemaVersion={version}, which is newer than "
                f"supported version {CONFIG_SCHEMA_VERSION}. Please upgrade roshi-google-chat-mcp."
            )

        defaults = data.get("defaults")
        if defaults is None:
            defaults = {}
        if not isinstance(defaults, dict):
            raise ConfigSchemaError(f"'defaults' in {self.path} must be an object.")

        accounts = data.get("accounts")
        if accounts is None:
            accounts = {}
        if not isinstance(accounts, dict):
            raise ConfigSchemaError(f"'accounts' in {self.path} must be an object.")

        return {
            "schemaVersion": version,
            "defaults": dict(defaults),
            "accounts": {str(k): dict(v) for k, v in accounts.items() if isinstance(v, dict)},
        }

    def resolve(self, *, account: str | None = None) -> tuple[dict[str, Any], dict[str, str], dict[str, Any]]:
        """Resolve effective values and their winning source layer (`default|workspace|account|env`)."""
        raw = self.load_raw()
        acct_key = _validate_account_key(account) if account else None
        ws_overrides = raw.get("defaults") or {}
        acct_overrides = (raw.get("accounts") or {}).get(acct_key, {}) if acct_key else {}

        effective: dict[str, Any] = {}
        sources: dict[str, str] = {}

        for key, spec in CONFIG_SCHEMA.items():
            val = spec["default"]
            src = "default"

            if key in ws_overrides and ws_overrides[key] is not None:
                val = _coerce_value(key, ws_overrides[key])
                src = "workspace"

            # Explicit `null` on an account override inherits the parent (workspace/default) value.
            if acct_key and key in acct_overrides and acct_overrides[key] is not None:
                val = _coerce_value(key, acct_overrides[key])
                src = "account"

            env_present, env_val = _read_env_override(key)
            if env_present:
                val = env_val
                src = "env"

            effective[key] = val
            sources[key] = src

        return effective, sources, raw

    def show(self, *, account: str | None = None) -> dict[str, Any]:
        """Return an inspectable, zero-secret summary of active config and layer provenance."""
        effective, sources, raw = self.resolve(account=account)
        return {
            "schema_version": raw.get("schemaVersion", CONFIG_SCHEMA_VERSION),
            "config_path": str(self.path),
            "exists": self.path.exists(),
            "account": _validate_account_key(account) if account else None,
            "effective": effective,
            "sources": sources,
            "overrides": {
                "defaults": raw.get("defaults") or {},
                "accounts": raw.get("accounts") or {},
            },
            "schema": {
                k: {
                    "type": v["type"],
                    "default": v["default"],
                    "env": list(v.get("env") or ()),
                    "description": v["description"],
                }
                for k, v in CONFIG_SCHEMA.items()
            },
        }

    def set_value(self, key: str, value: Any, *, account: str | None = None) -> dict[str, Any]:
        """Set or reset (`value=None` to inherit parent) a typed setting atomically."""
        coerced = _coerce_value(key, value)
        raw = self.load_raw()
        raw["schemaVersion"] = CONFIG_SCHEMA_VERSION

        if account:
            acct_key = _validate_account_key(account)
            accounts = raw.setdefault("accounts", {})
            bucket = accounts.setdefault(acct_key, {})
            if coerced is None:
                # Remove override (or clear explicit null) so account cleanly inherits parent.
                bucket.pop(key, None)
                if not bucket:
                    accounts.pop(acct_key, None)
            else:
                bucket[key] = coerced
        else:
            defaults = raw.setdefault("defaults", {})
            if coerced is None:
                defaults.pop(key, None)
            else:
                defaults[key] = coerced

        atomic_write_json(self.path, raw, root=self.state_dir)
        return self.show(account=account)


def get_effective_value(
    key: str,
    *,
    state_dir: Path | str | None = None,
    account: str | None = None,
) -> Any:
    """Fast local lookup honoring env -> account -> workspace -> default (never writes disk)."""
    if key not in CONFIG_SCHEMA:
        raise ConfigError(f"Unknown config key: {key!r}")
    # Fast path: env var wins immediately with zero disk I/O.
    env_present, env_val = _read_env_override(key)
    if env_present:
        return env_val
    store = ConfigStore(state_dir=state_dir)
    if not store.path.exists():
        return CONFIG_SCHEMA[key]["default"]
    try:
        effective, _, _ = store.resolve(account=account)
        return effective[key]
    except ConfigError:
        return CONFIG_SCHEMA[key]["default"]


def get_effective_bool(
    key: str,
    *,
    state_dir: Path | str | None = None,
    account: str | None = None,
    default: bool = False,
) -> bool:
    try:
        val = get_effective_value(key, state_dir=state_dir, account=account)
        return bool(val) if val is not None else default
    except ConfigError:
        return default


def get_effective_int(
    key: str,
    *,
    state_dir: Path | str | None = None,
    account: str | None = None,
    default: int = 0,
) -> int:
    try:
        val = get_effective_value(key, state_dir=state_dir, account=account)
        return int(val) if val is not None else default
    except (ConfigError, TypeError, ValueError):
        return default


def get_effective_float(
    key: str,
    *,
    state_dir: Path | str | None = None,
    account: str | None = None,
    default: float = 0.0,
) -> float:
    try:
        val = get_effective_value(key, state_dir=state_dir, account=account)
        return float(val) if val is not None else default
    except (ConfigError, TypeError, ValueError):
        return default
