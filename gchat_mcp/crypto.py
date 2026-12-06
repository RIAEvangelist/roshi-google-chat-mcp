"""Local secret encryption for Roshi's Google Chat MCP tokens, cookies, and webhooks.

Uses native Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` via stdlib `ctypes`)
on Windows so secrets are cryptographically bound to the current OS user profile with
zero third-party dependencies. On macOS/Linux (or when DPAPI is unavailable), uses
authenticated PBKDF2-HMAC-SHA256 + HMAC-SHA256 stream encryption backed by an owner-only
(`0600`) machine key at `~/.roshi-google-chat-mcp/.vault_key`.

SECURITY CONTRACT:
- Never log, print, or include decrypted secrets in exception messages or return dicts.
- Supports seamless backward-compatible reads of legacy plaintext JSON files (and
  transparently encrypts them on the next write).
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from .policy import DEFAULT_STATE_DIR

_ENTROPY = b"roshi-google-chat-mcp-v1"
_MAC_DOMAIN = b"gchat-v1"


class SecretCryptoError(RuntimeError):
    """Raised when encrypting or decrypting local vault secrets fails."""


def _tighten_permissions(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


# --- Windows DPAPI implementation (stdlib ctypes) ---

if sys.platform == "win32":

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = ctypes.c_bool
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = ctypes.c_bool
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(plaintext: bytes, entropy: bytes = _ENTROPY) -> bytes:
    if sys.platform != "win32":
        raise SecretCryptoError("DPAPI is only available on Windows")
    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(len(plaintext), in_buf)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "roshi-google-chat-mcp",
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretCryptoError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes, entropy: bytes = _ENTROPY) -> bytes:
    if sys.platform != "win32":
        raise SecretCryptoError("DPAPI is only available on Windows")
    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(len(ciphertext), in_buf)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise SecretCryptoError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


# --- Portable authenticated fallback (macOS/Linux or DPAPI-free environments) ---


def _load_or_create_master_key(state_dir: Path) -> bytes:
    _ensure_private_dir(state_dir)
    key_path = state_dir / ".vault_key"
    if key_path.exists():
        raw = key_path.read_text(encoding="utf-8").strip()
        try:
            key = base64.urlsafe_b64decode(raw.encode("ascii"))
            if len(key) == 32:
                return key
        except Exception as exc:
            raise SecretCryptoError("Corrupt local vault key") from exc
    key = secrets.token_bytes(32)
    key_path.write_text(base64.urlsafe_b64encode(key).decode("ascii") + "\n", encoding="utf-8")
    _tighten_permissions(key_path)
    return key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            enc_key,
            nonce + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _hmac_stream_encrypt(plaintext: bytes, master_key: bytes) -> dict[str, str]:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", master_key, salt, 120_000, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    stream = _keystream(enc_key, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, _MAC_DOMAIN + salt + nonce + ct, hashlib.sha256).digest()
    return {
        "scheme": "hmac-ctr-sha256-v1",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def _hmac_stream_decrypt(envelope: dict[str, str], master_key: bytes) -> bytes:
    salt = base64.b64decode(envelope["salt"])
    nonce = base64.b64decode(envelope["nonce"])
    ct = base64.b64decode(envelope["ct"])
    tag = base64.b64decode(envelope["tag"])
    derived = hashlib.pbkdf2_hmac("sha256", master_key, salt, 120_000, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    expected = hmac.new(mac_key, _MAC_DOMAIN + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise SecretCryptoError("Secret vault integrity check failed (invalid MAC)")
    stream = _keystream(enc_key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream))


def is_encrypted_envelope(obj: Any) -> bool:
    return (
        isinstance(obj, dict)
        and obj.get("scheme") in ("win32-dpapi-v1", "hmac-ctr-sha256-v1")
        and ("blob" in obj or "ct" in obj)
    )


def encrypt_json_secret(payload: Any, state_dir: Path = DEFAULT_STATE_DIR) -> dict[str, Any]:
    """Encrypt any JSON-serializable secret payload using DPAPI (Windows) or authenticated keyfile."""
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if sys.platform == "win32":
        try:
            blob = _dpapi_protect(raw)
            return {
                "scheme": "win32-dpapi-v1",
                "blob": base64.b64encode(blob).decode("ascii"),
            }
        except SecretCryptoError:
            pass
    master_key = _load_or_create_master_key(state_dir)
    return _hmac_stream_encrypt(raw, master_key)


def decrypt_json_secret(envelope: dict[str, Any], state_dir: Path = DEFAULT_STATE_DIR) -> Any:
    """Decrypt a secret envelope created by `encrypt_json_secret`."""
    scheme = envelope.get("scheme")
    if scheme == "win32-dpapi-v1":
        raw = _dpapi_unprotect(base64.b64decode(envelope["blob"]))
    elif scheme == "hmac-ctr-sha256-v1":
        master_key = _load_or_create_master_key(state_dir)
        raw = _hmac_stream_decrypt(envelope, master_key)
    else:
        raise SecretCryptoError(f"Unsupported secret vault scheme: {scheme!r}")
    return json.loads(raw.decode("utf-8"))


def write_encrypted_json(path: Path, payload: Any, state_dir: Path = DEFAULT_STATE_DIR) -> str:
    """Encrypt and atomically write a secret payload to disk. Returns the scheme used."""
    _ensure_private_dir(path.parent)
    envelope = encrypt_json_secret(payload, state_dir=state_dir)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    _tighten_permissions(tmp)
    os.replace(tmp, path)
    _tighten_permissions(path)
    return str(envelope["scheme"])


def read_encrypted_json(path: Path, state_dir: Path = DEFAULT_STATE_DIR) -> Any:
    """Read and decrypt a secret JSON file; transparently reads legacy plaintext JSON too."""
    loaded = json.loads(path.read_text(encoding="utf-8"))
    if is_encrypted_envelope(loaded):
        return decrypt_json_secret(loaded, state_dir=state_dir)
    return loaded


def active_crypto_backend() -> str:
    """Describe the active local credential encryption backend."""
    if sys.platform == "win32":
        return "win32-dpapi-v1 (Windows DPAPI user-bound encryption)"
    return "hmac-ctr-sha256-v1 (PBKDF2-HMAC-SHA256 + owner-only 0600 keyfile)"
