"""Zero-dependency Offline QR Code SVG Encoder & Intranet (LAN) Phone-Pairing Auth Helpers.

100% Python stdlib — zero internet access, zero third-party packages, zero query-string
token leakage:
  1. Pure-Python ISO/IEC 18004 QR Code generator (Byte mode, Versions 1–10, ECC Level M)
     producing crisp vector `<svg>` graphics that scan cleanly on iOS & Android cameras.
  2. Hash-fragment pairing links (`http://<lan_ip>:<port>/#pair=<token>`):
     - URL fragments (`#...`) are NEVER sent over the wire in HTTP request logs or Referer headers.
     - On arrival, a tiny inline bootstrap script wipes the hash immediately via `history.replaceState`
       and exchanges the token for an `HttpOnly; SameSite=Lax` HMAC session cookie (`roshi_lan_session`).
     - Rotating the Bearer token automatically invalidates all previously issued phone cookies.
  3. Clean dark-gold HTML Intranet Sign-In Gate for LAN browsers that open the URL without
     scanning the QR code (instead of a raw JSON `401 Unauthorized` screen).
"""

from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import re
import urllib.parse
from collections.abc import Iterable, Mapping
from http.cookies import SimpleCookie
from typing import Any

SESSION_COOKIE_NAME = "roshi_lan_session"
_COOKIE_DOMAIN_SEP = "roshi-lan-session-v1"

# ── Pure-Python ISO/IEC 18004 QR Code Generator (Byte Mode, ECC Level M, V1–V10) ──

# GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            next_poly[j] ^= coeff
            next_poly[j + 1] ^= _gf_mul(coeff, factor)
        poly = next_poly
    return poly


def _rs_remainder(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator(ec_count)
    rem = [0] * ec_count
    for b in data:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for j in range(ec_count):
                rem[j] ^= _gf_mul(gen[j + 1], factor)
    return rem


# QR Version table for Error Correction Level M (15% recovery):
# version: (total_codewords, ec_per_block, group1_blocks, group1_data, group2_blocks, group2_data, align_coords)
_QR_VERSION_M: dict[int, tuple[int, int, int, int, int, int, tuple[int, ...]]] = {
    1: (26, 10, 1, 16, 0, 0, ()),
    2: (44, 16, 1, 28, 0, 0, (6, 18)),
    3: (70, 26, 1, 44, 0, 0, (6, 22)),
    4: (100, 18, 2, 32, 0, 0, (6, 26)),
    5: (134, 24, 2, 43, 0, 0, (6, 30)),
    6: (172, 16, 4, 27, 0, 0, (6, 34)),
    7: (196, 18, 4, 31, 0, 0, (6, 22, 38)),
    8: (242, 22, 2, 38, 2, 39, (6, 24, 42)),
    9: (292, 22, 3, 36, 2, 37, (6, 26, 46)),
    10: (346, 26, 4, 43, 1, 44, (6, 28, 50)),
}

# Format info bits (15-bit BCH(15,5) masked with 0x5412) for ECC Level M (00) + masks 0..7
_FORMAT_INFO_M: tuple[int, ...] = (
    0x5412,
    0x5125,
    0x5E7C,
    0x5B4B,
    0x45F9,
    0x40CE,
    0x4F97,
    0x4AA0,
)

# Version info bits (18-bit BCH(18,6)) for versions 7..10
_VERSION_INFO: dict[int, int] = {
    7: 0x07C94,
    8: 0x085BC,
    9: 0x09A99,
    10: 0x0A4D3,
}


def _select_qr_version(byte_len: int) -> int:
    for ver in range(1, 11):
        _, _, g1b, g1d, g2b, g2d, _ = _QR_VERSION_M[ver]
        data_cap_bits = (g1b * g1d + g2b * g2d) * 8
        count_bits = 8 if ver <= 9 else 16
        needed_bits = 4 + count_bits + byte_len * 8
        if needed_bits <= data_cap_bits:
            return ver
    raise ValueError(f"QR payload too long ({byte_len} bytes; max 213 bytes for V1-V10 ECC-M).")


def _encode_qr_codewords(payload: bytes, ver: int) -> list[int]:
    _, ec_per_block, g1b, g1d, g2b, g2d, _ = _QR_VERSION_M[ver]
    total_data_cw = g1b * g1d + g2b * g2d
    count_bits = 8 if ver <= 9 else 16

    bits: list[int] = []

    def _push(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    _push(0b0100, 4)  # Byte mode
    _push(len(payload), count_bits)
    for b in payload:
        _push(b, 8)

    cap_bits = total_data_cw * 8
    term_len = min(4, cap_bits - len(bits))
    _push(0, term_len)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw: list[int] = []
    for i in range(0, len(bits), 8):
        byte_val = 0
        for j in range(8):
            byte_val = (byte_val << 1) | bits[i + j]
        data_cw.append(byte_val)

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_bytes[pad_idx % 2])
        pad_idx += 1

    # Split into RS blocks & interleave
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for count, size in ((g1b, g1d), (g2b, g2d)):
        for _ in range(count):
            blk = data_cw[offset : offset + size]
            offset += size
            data_blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ec_per_block))

    interleaved: list[int] = []
    max_data_len = max(len(b) for b in data_blocks)
    for i in range(max_data_len):
        for blk in data_blocks:
            if i < len(blk):
                interleaved.append(blk[i])
    for i in range(ec_per_block):
        for blk in ec_blocks:
            interleaved.append(blk[i])
    return interleaved


def _build_base_matrix(ver: int) -> tuple[list[list[bool]], list[list[bool]]]:
    size = ver * 4 + 17
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, val: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            modules[r][c] = val
            is_func[r][c] = True

    def _draw_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_core = 2 <= dr <= 4 and 2 <= dc <= 4
                    _set_func(r, c, in_outer and (on_border or in_core))

    _draw_finder(0, 0)
    _draw_finder(0, size - 7)
    _draw_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        bit = (i % 2) == 0
        _set_func(6, i, bit)
        _set_func(i, 6, bit)

    # Alignment patterns
    coords = _QR_VERSION_M[ver][6]
    for r0 in coords:
        for c0 in coords:
            if (r0 == 6 and c0 == 6) or (r0 == 6 and c0 == size - 7) or (r0 == size - 7 and c0 == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = max(abs(dr), abs(dc)) != 1
                    _set_func(r0 + dr, c0 + dc, val)

    # Dark module & reserved format info cells
    _set_func(size - 8, 8, True)
    for i in range(9):
        if i != 6:
            _set_func(8, i, False)
            _set_func(i, 8, False)
    for i in range(8):
        _set_func(8, size - 1 - i, False)
        _set_func(size - 1 - i, 8, False)

    # Version info (V7+)
    if ver in _VERSION_INFO:
        vbits = _VERSION_INFO[ver]
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            a = size - 11 + (i % 3)
            b = i // 3
            _set_func(a, b, bit)
            _set_func(b, a, bit)

    return modules, is_func


def _apply_format_bits(modules: list[list[bool]], mask: int) -> None:
    size = len(modules)
    fbits = _FORMAT_INFO_M[mask]
    # Vertical near top-left & bottom-left
    for i in range(6):
        modules[i][8] = bool((fbits >> i) & 1)
    modules[7][8] = bool((fbits >> 6) & 1)
    modules[8][8] = bool((fbits >> 7) & 1)
    modules[8][7] = bool((fbits >> 8) & 1)
    for i in range(9, 15):
        modules[8][14 - i] = bool((fbits >> i) & 1)

    # Second copy: top-right & bottom-left
    for i in range(8):
        modules[8][size - 1 - i] = bool((fbits >> i) & 1)
    for i in range(8, 15):
        modules[size - 15 + i][8] = bool((fbits >> i) & 1)
    modules[size - 8][8] = True


def _mask_cond(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty_score(m: list[list[bool]]) -> int:
    size = len(m)
    score = 0
    # 1. Runs of 5+ same color in rows and columns
    for r in range(size):
        run = 1
        for c in range(1, size):
            if m[r][c] == m[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for c in range(size):
        run = 1
        for r in range(1, size):
            if m[r][c] == m[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    # 2. 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = m[r][c]
            if v == m[r][c + 1] == m[r + 1][c] == m[r + 1][c + 1]:
                score += 3
    # 3. Balance of dark modules
    dark = sum(1 for row in m for cell in row if cell)
    total = size * size
    score += abs(dark * 20 - total * 10) // total * 10
    return score


def build_qr_matrix(text: str) -> list[list[bool]]:
    """Build a standard ISO/IEC 18004 QR code boolean matrix (ECC Level M) for `text`."""
    payload = text.encode("utf-8")
    ver = _select_qr_version(len(payload))
    codewords = _encode_qr_codewords(payload, ver)
    base, is_func = _build_base_matrix(ver)
    size = len(base)

    # Place data bits in upward/downward 2-column zig-zag
    bit_stream: list[bool] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            bit_stream.append(bool((cw >> shift) & 1))

    idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    base[r][c] = bit_stream[idx] if idx < len(bit_stream) else False
                    idx += 1
        col -= 2
        upward = not upward

    best_matrix: list[list[bool]] | None = None
    best_score = 10**9
    for mask in range(8):
        cand = [row[:] for row in base]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_cond(mask, r, c):
                    cand[r][c] = not cand[r][c]
        _apply_format_bits(cand, mask)
        sc = _penalty_score(cand)
        if sc < best_score:
            best_score = sc
            best_matrix = cand
    assert best_matrix is not None
    return best_matrix


def render_qr_svg(
    text: str,
    *,
    quiet_zone: int = 4,
    fg: str = "#08101c",
    bg: str = "#ffffff",
    size_px: int = 180,
) -> str:
    """Render a crisp, 100% offline vector SVG QR code (zero external packages or network)."""
    matrix = build_qr_matrix(text)
    n = len(matrix)
    dim = n + 2 * quiet_zone
    paths: list[str] = []
    for r, row in enumerate(matrix):
        y = r + quiet_zone
        c = 0
        while c < n:
            if row[c]:
                start = c
                while c < n and row[c]:
                    c += 1
                w = c - start
                paths.append(f"M{start + quiet_zone} {y}h{w}v1h-{w}z")
            else:
                c += 1
    d = "".join(paths)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
        f'width="{size_px}" height="{size_px}" shape-rendering="crispEdges" role="img" aria-label="Intranet Access QR Code">'
        f'<rect width="{dim}" height="{dim}" fill="{bg}" rx="2"/>'
        f'<path d="{d}" fill="{fg}"/>'
        "</svg>"
    )


# ── HMAC Session Cookie Auth & Hash-Fragment Phone Pairing ────────────────────


def compute_session_cookie_value(bearer_token: str) -> str:
    """Derive a deterministic HMAC cookie value bound to `bearer_token` (rotation auto-revokes all cookies)."""
    tok = (bearer_token or "").strip()
    if not tok:
        return ""
    return hmac.new(tok.encode("utf-8"), _COOKIE_DOMAIN_SEP.encode("utf-8"), hashlib.sha256).hexdigest()


def build_session_set_cookie_header(bearer_token: str, *, secure: bool = False, max_age: int = 30 * 86400) -> str:
    val = compute_session_cookie_value(bearer_token)
    parts = [
        f"{SESSION_COOKIE_NAME}={val}",
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        f"Max-Age={int(max_age)}",
    ]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def build_clear_session_cookie_header() -> str:
    return f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"


def verify_session_cookie_header(cookie_header: str | None, expected_bearer_token: str) -> bool:
    """Verify `Cookie: roshi_lan_session=<hmac>` in constant time."""
    expected_tok = (expected_bearer_token or "").strip()
    raw = (cookie_header or "").strip()
    if not expected_tok or not raw or SESSION_COOKIE_NAME not in raw:
        return False
    jar = SimpleCookie()
    try:
        jar.load(raw)
    except Exception:
        return False
    morsel = jar.get(SESSION_COOKIE_NAME)
    if not morsel or not morsel.value:
        return False
    expected_val = compute_session_cookie_value(expected_tok)
    return hmac.compare_digest(morsel.value.strip(), expected_val)


def verify_bearer_or_cookie(headers: Any, expected_bearer_token: str) -> bool:
    """Accept EITHER `Authorization: Bearer <token>` OR valid `roshi_lan_session` HttpOnly cookie."""
    expected = (expected_bearer_token or "").strip()
    if not expected or headers is None:
        return False
    auth_hdr = ""
    cookie_hdr = ""
    try:
        auth_hdr = str(headers.get("Authorization") or "").strip()
        cookie_hdr = str(headers.get("Cookie") or "").strip()
    except Exception:
        pass
    if auth_hdr.lower().startswith("bearer "):
        provided = auth_hdr[7:].strip()
        if provided and hmac.compare_digest(provided, expected):
            return True
    return verify_session_cookie_header(cookie_hdr, expected)


def detect_machine_slug() -> str:
    """Return clean RFC 1123/6762 lowercase machine name prefix, e.g. `codex-prime`."""
    import re
    import socket

    raw = (socket.gethostname() or "").strip().split(".", 1)[0]
    return re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")


def detect_mdns_hostname(local_hostname: str = "") -> str:
    """Return single-label RFC 6762 mDNS hostname, e.g. `codex-prime-roshi-env.local` (or `codex-prime.local`).

    Single-label `<name>.local` resolves natively via mDNS on Windows 10/11 (dnscache),
    iOS, macOS, Android 12+, and Linux Avahi without any `hosts` file edits.
    """
    import re

    slug = detect_machine_slug()
    hn = (local_hostname or "").strip().lower().rstrip(".")
    if hn:
        base = hn[:-6] if hn.endswith(".local") else hn
        base_slug = re.sub(r"[^a-z0-9-]+", "-", base).strip("-")
        if slug and base_slug and not base_slug.startswith(f"{slug}-"):
            label = f"{slug}-{base_slug}"
        else:
            label = base_slug or slug
        label = label[:63].strip("-")
        return f"{label}.local" if label else ""
    return f"{slug}.local" if slug else ""


def _is_tcp_port_occupied(host: str, port: int) -> bool:
    """Detect active TCP listener even on Windows where SO_REUSEADDR silently allows double-binding."""
    import socket

    if int(port or 0) <= 0:
        return False
    probe_host = "127.0.0.1" if host in ("", "0.0.0.0", "::") else host
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(0.05)
        return s.connect_ex((probe_host, int(port))) == 0
    except OSError:
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass


def bind_http_server_with_fallback(
    server_cls: type,
    host: str,
    preferred_port: int,
    handler_cls: type,
    *args: Any,
    **kwargs: Any,
) -> tuple[Any, int, bool]:
    """Bind `server_cls((host, preferred_port), handler_cls)`; on port conflict, bind any free OS port (`port=0`).

    Returns `(server_instance, actual_port, fell_back_to_random_port)`.
    Because Roshi MCPs are reached via canonical `.local` / mDNS domains through Roshi's Server Manager,
    any open internal port works seamlessly once registered.
    """
    import errno as _errno

    target_port = int(preferred_port or 0)
    if target_port > 0 and _is_tcp_port_occupied(host, target_port):
        srv = server_cls((host, 0), handler_cls, *args, **kwargs)
        return srv, int(srv.server_address[1]), True
    try:
        srv = server_cls((host, target_port), handler_cls, *args, **kwargs)
        return srv, int(srv.server_address[1]), False
    except OSError as exc:
        winerr = getattr(exc, "winerror", None)
        is_port_busy = (
            exc.errno in (_errno.EADDRINUSE, _errno.EACCES)
            or winerr in (10048, 10013)
        )
        if target_port == 0 or not is_port_busy:
            raise
        srv = server_cls((host, 0), handler_cls, *args, **kwargs)
        return srv, int(srv.server_address[1]), True


def _is_local_port_80_active() -> bool:
    """Quick 25ms loopback probe to see if Roshi Server Manager's port-80 hostname router is active."""
    import socket

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(0.05)
        return s.connect_ex(("127.0.0.1", 80)) == 0
    except OSError:
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass


def build_lan_share_payload(
    *,
    service_name: str,
    local_hostname: str,
    port: int,
    lan_ips: list[str],
    bearer_token: str,
    intranet_enabled: bool,
    mdns_hostname: str | None = None,
    port_80_active: bool | None = None,
) -> dict[str, Any]:
    """Build loopback-only phone/intranet sharing payload with offline SVG QR codes & #pair= links.

    Supports both machine-prefixed mDNS (`http://<machine>.<canonical-hostname>/#pair=...`, default)
    and direct LAN IP (`http://<lan_ip>:<port>/#pair=...`) so users can pick mDNS or IP cleanly.
    """
    tok = (bearer_token or "").strip()
    primary_ip = lan_ips[0] if lan_ips else ""
    mdns_host = (mdns_hostname or "").strip().lower().rstrip(".") or detect_mdns_hostname(local_hostname)
    if mdns_host and not mdns_host.endswith(".local"):
        mdns_host = f"{mdns_host}.local"
    has_p80 = _is_local_port_80_active() if port_80_active is None else bool(port_80_active)
    if mdns_host:
        # When Server Manager's port-80 reverse proxy is active, omit the port completely!
        mdns_base = f"http://{mdns_host}/" if (has_p80 and local_hostname) else (f"http://{mdns_host}:{int(port)}/" if int(port) > 0 else f"http://{mdns_host}/")
    else:
        mdns_base = ""
    ip_base = f"http://{primary_ip}:{int(port)}/" if (primary_ip and int(port) > 0) else ""
    canonical_base = f"https://{local_hostname}/" if local_hostname else ""
    machine_slug = detect_machine_slug()
    trust_mdns_url = f"http://{machine_slug}.local/trust" if (machine_slug and has_p80) else ""
    trust_ip_url = f"http://{primary_ip}/trust" if (primary_ip and has_p80) else ""
    trust_url = trust_mdns_url or trust_ip_url
    default_mode = "mdns" if mdns_base else "ip"

    if not intranet_enabled or not tok:
        return {
            "status": "local_only",
            "service_name": service_name,
            "intranet_enabled": False,
            "default_mode": default_mode,
            "mdns_hostname": mdns_host,
            "mdns_base_url": mdns_base,
            "mdns_share_url": "",
            "mdns_qr_svg": "",
            "ip_base_url": ip_base,
            "ip_share_url": "",
            "ip_qr_svg": "",
            "lan_base_url": ip_base,
            "canonical_base_url": canonical_base,
            "trust_url": trust_url,
            "trust_mdns_url": trust_mdns_url,
            "trust_ip_url": trust_ip_url,
            "trust_qr_svg": "",
            "share_url": "",
            "canonical_share_url": "",
            "qr_svg": "",
            "canonical_qr_svg": "",
            "lan_ips": list(lan_ips),
            "port": int(port),
        }

    # Hash fragment (#pair=...) never travels in HTTP logs/Referer and is wiped immediately into an HttpOnly cookie
    mdns_share_url = f"{mdns_base}#pair={tok}" if mdns_base else ""
    ip_share_url = f"{ip_base}#pair={tok}" if ip_base else ""
    canonical_share_url = f"{canonical_base}#pair={tok}" if canonical_base else ""
    mdns_qr_svg = render_qr_svg(mdns_share_url, size_px=188) if mdns_share_url else ""
    ip_qr_svg = render_qr_svg(ip_share_url, size_px=188) if ip_share_url else ""
    canonical_qr_svg = render_qr_svg(canonical_share_url, size_px=188) if canonical_share_url else ""
    trust_qr_svg = render_qr_svg(trust_url, size_px=188) if trust_url else ""

    share_url = mdns_share_url or ip_share_url or canonical_share_url
    qr_svg = mdns_qr_svg or ip_qr_svg or canonical_qr_svg

    return {
        "status": "ok",
        "service_name": service_name,
        "intranet_enabled": True,
        "default_mode": default_mode,
        "mdns_hostname": mdns_host,
        "mdns_base_url": mdns_base,
        "mdns_share_url": mdns_share_url,
        "mdns_qr_svg": mdns_qr_svg,
        "ip_base_url": ip_base,
        "ip_share_url": ip_share_url,
        "ip_qr_svg": ip_qr_svg,
        "lan_base_url": ip_base,
        "canonical_base_url": canonical_base,
        "trust_url": trust_url,
        "trust_mdns_url": trust_mdns_url,
        "trust_ip_url": trust_ip_url,
        "trust_qr_svg": trust_qr_svg,
        "share_url": share_url,
        "canonical_share_url": canonical_share_url,
        "qr_svg": qr_svg,
        "canonical_qr_svg": canonical_qr_svg,
        "lan_ips": list(lan_ips),
        "port": int(port),
    }


def render_lan_signin_gate_html(service_name: str, *, canonical_hostname: str = "") -> bytes:
    """Sleek dark-gold HTML Intranet Sign-In Gate (also auto-completes `#pair=<token>` QR scans!)."""
    safe_name = html.escape(service_name or "Roshi Local Sanctuary")
    safe_host = html.escape(canonical_hostname or "")
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{safe_name} — Intranet Sign-In</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: radial-gradient(circle at 50% 30%, #111d30 0%, #08101c 75%);
    color: #e6eef8; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    padding: 18px;
  }}
  .card {{
    width: 100%; max-width: 420px; padding: 28px 26px; border-radius: 18px;
    background: rgba(14, 23, 38, 0.94); border: 1px solid rgba(212, 168, 83, 0.36);
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
  }}
  .pill {{
    display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700;
    color: #d4a853; background: rgba(212, 168, 83, 0.14); border: 1px solid rgba(212, 168, 83, 0.34);
    margin-bottom: 10px;
  }}
  h1 {{ margin: 0 0 8px; font-size: 20px; color: #f8fafc; }}
  p {{ margin: 0 0 18px; font-size: 13.5px; color: #9aa9be; line-height: 1.5; }}
  input {{
    width: 100%; padding: 11px 13px; border-radius: 10px; font-size: 14px;
    font-family: ui-monospace, Menlo, Consolas, monospace;
    background: #08101c; color: #e6eef8; border: 1px solid #2b3c54; margin-bottom: 12px;
  }}
  input:focus {{ outline: none; border-color: #d4a853; }}
  input:focus-visible, button:focus-visible, a:focus-visible, [tabindex]:focus-visible {{
    outline: 2px solid #12d9c4; outline-offset: 2px;
  }}
  .sr-only {{
    position: absolute; width: 1px; height: 1px; overflow: hidden;
    clip-path: inset(50%); white-space: nowrap; border: 0; padding: 0; margin: -1px;
  }}
  .skip-link {{
    position: fixed; inset-block-start: -120px; inset-inline-start: 14px; z-index: 200;
    padding: 9px 14px; border-radius: 8px; background: #12d9c4; color: #06101c;
    font-weight: 700; font-size: 13px; text-decoration: none;
  }}
  .skip-link:focus, .skip-link:focus-visible {{ inset-block-start: 14px; }}
  button {{
    width: 100%; padding: 11px 16px; border-radius: 10px; border: none; cursor: pointer;
    background: linear-gradient(135deg, #d4a853, #e6c278); color: #08101c;
    font-weight: 700; font-size: 14px;
  }}
  .err {{ margin-top: 12px; font-size: 13px; color: #f87171; min-height: 18px; }}
  .note {{ margin-top: 14px; font-size: 12px; color: #7e90a8; }}
</style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <main id="main-content" tabindex="-1" class="card">
    <div class="pill">INTRANET (LAN) ACCESS</div>
    <h1>{safe_name}</h1>
    <p id="status-msg">Enter the local Intranet access token shown on the host computer (or scan the QR code from the host dashboard).</p>
    <form id="pair-form">
      <label class="sr-only" for="tok-input">Intranet access token</label>
      <input id="tok-input" type="password" autocomplete="off" placeholder="rsh_..." required />
      <button type="submit" id="submit-btn">Sign In on This Device</button>
    </form>
    <div class="err" id="err-box" role="alert" aria-live="assertive"></div>
    <div class="note">Sets a secure HttpOnly session cookie on this device — no token stays in the URL bar.{f" ({safe_host})" if safe_host else ""}</div>
    <div class="note" style="margin-top:10px;padding-top:10px;border-top:1px solid rgba(255,255,255,0.08);">
      Want trusted HTTPS padlock &amp; Installable App (PWA)? <a id="trust-link" href="/trust" style="color:#d4a853;font-weight:600;">Install Local CA Certificate</a>
    </div>
  </main>
  <script>
    (function() {{
      function syncPairingDocumentLocale() {{
        try {{
          var sp = new URLSearchParams(window.location.search).get("lang");
          var raw = sp || (navigator.languages && navigator.languages[0]) || navigator.language || "en";
          var loc = (typeof Intl !== "undefined" && Intl.Locale) ? new Intl.Locale(raw) : null;
          var base = loc ? loc.language : String(raw).split("-")[0].toLowerCase();
          document.documentElement.lang = sp ? raw : (base || "en");
          document.documentElement.dir = ["ar", "he", "fa", "ur"].indexOf(base) >= 0 ? "rtl" : "ltr";
        }} catch (_) {{}}
      }}
      syncPairingDocumentLocale();
      async function exchange(token) {{
        var err = document.getElementById("err-box");
        var msg = document.getElementById("status-msg");
        err.textContent = "";
        try {{
          var r = await fetch("/api/v1/hosting/session", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json", "Authorization": "Bearer " + token }},
            body: JSON.stringify({{ token: token }})
          }});
          if (r.ok) {{
            msg.textContent = "Device paired! Opening {safe_name}…";
            window.location.replace("/");
            return;
          }}
          var d = await r.json().catch(function() {{ return {{}}; }});
          err.textContent = d.error || "Invalid Intranet token. Check the host dashboard or scan a fresh QR code.";
        }} catch (e) {{
          err.textContent = "Connection error: " + e.message;
        }}
      }}
      var h = window.location.hash || "";
      var m = h.match(/[#&]pair=([^&]+)/);
      if (m && m[1]) {{
        var tok = decodeURIComponent(m[1]);
        try {{ window.history.replaceState(null, "", window.location.pathname + window.location.search); }} catch (_) {{}}
        document.getElementById("status-msg").textContent = "Pairing this device automatically…";
        exchange(tok);
      }}
      document.getElementById("pair-form").addEventListener("submit", function(ev) {{
        ev.preventDefault();
        var t = (document.getElementById("tok-input").value || "").trim();
        if (t) exchange(t);
      }});
    }})();
  </script>
</body>
</html>"""
    return doc.encode("utf-8")


# Lightweight inline script snippet injected into dashboard pages so scanning a QR code
# while already permitted (or on loopback) still immediately strips `#pair=...` and stores the cookie.
LAN_PAIR_BOOTSTRAP_SCRIPT = """<script>
(function(){
  try {
    var h = window.location.hash || '';
    var m = h.match(/[#&]pair=([^&]+)/);
    if (!m || !m[1]) return;
    var tok = decodeURIComponent(m[1]);
    try { window.history.replaceState(null, '', window.location.pathname + window.location.search); } catch (_) {}
    fetch('/api/v1/hosting/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + tok },
      body: JSON.stringify({ token: tok })
    }).then(function(r){ if (r.ok) window.location.reload(); }).catch(function(){});
  } catch (_) {}
})();
</script>"""


# Universal drop-in Phone / Intranet Offline QR + Copy Share Link widget script.
# Works cleanly in ANY Roshi MCP dashboard with zero external dependencies:
# - Handles `#pair=<token>` QR scan cookie pairing + immediate URL bar cleanup.
# - On the host machine when Intranet (LAN) is enabled, renders an offline SVG QR code,
#   1-click "Copy Share Link", "Copy Token", and IP/.local QR switcher inside the hosting
#   card (or as a sleek compact bar if the dashboard uses a modal for hosting).
# - Reacts automatically when the user toggles Intranet mode or rotates the token.
LAN_SHARE_WIDGET_SCRIPT = """<script>
(function(){
  // 1. Handle #pair=<token> QR scan -> exchange for HttpOnly cookie & wipe URL hash immediately
  try {
    var h = window.location.hash || '';
    var m = h.match(/[#&]pair=([^&]+)/);
    if (m && m[1]) {
      var tok = decodeURIComponent(m[1]);
      try { window.history.replaceState(null, '', window.location.pathname + window.location.search); } catch (_) {}
      fetch('/api/v1/hosting/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + tok },
        body: JSON.stringify({ token: tok })
      }).then(function(r){ if (r.ok) window.location.reload(); }).catch(function(){});
      return;
    }
  } catch (_) {}

  // Skip auto-widget if page already renders its own dedicated #hosting-share-box
  if (document.getElementById('hosting-share-box')) return;

  var savedMode = 'mdns';
  try {
    var sm = window.localStorage && window.localStorage.getItem('roshi_lan_share_mode');
    if (sm === 'ip' || sm === 'mdns') savedMode = sm;
  } catch (_) {}
  var state = { data: null, mode: savedMode, collapsed: false };

  function copyClip(text, btn, doneLabel) {
    if (!text) return;
    var orig = btn ? btn.textContent : '';
    function ok() {
      if (btn) {
        btn.textContent = doneLabel || 'Copied!';
        setTimeout(function(){ btn.textContent = orig; }, 1600);
      }
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(ok).catch(function(){ fallbackCopy(text); ok(); });
    } else {
      fallbackCopy(text); ok();
    }
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.cssText = 'position:fixed;opacity:0;pointer-events:none;';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (_) {}
    ta.remove();
  }

  function ensureHost() {
    var el = document.getElementById('roshi-lan-qr-widget');
    if (el) return el;
    var container =
      document.getElementById('hosting-card') ||
      document.getElementById('hosting-panel') ||
      document.getElementById('hosting-section') ||
      document.querySelector('.hosting-card') ||
      document.querySelector('[data-roshi-hosting]');
    el = document.createElement('div');
    el.id = 'roshi-lan-qr-widget';
    if (container) {
      el.style.cssText = 'margin-top:12px;padding:14px;border-radius:12px;background:rgba(8,16,28,0.86);border:1px solid rgba(212,168,83,0.34);color:#e6eef8;font-family:system-ui,-apple-system,Segoe UI,sans-serif;';
      container.appendChild(el);
    } else {
      el.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:99990;max-width:360px;padding:14px;border-radius:14px;background:rgba(10,18,32,0.96);border:1px solid rgba(212,168,83,0.45);box-shadow:0 16px 42px rgba(0,0,0,0.55);color:#e6eef8;font-family:system-ui,-apple-system,Segoe UI,sans-serif;backdrop-filter:blur(10px);';
      document.body.appendChild(el);
    }
    return el;
  }

  function render() {
    var d = state.data;
    var existing = document.getElementById('roshi-lan-qr-widget');
    if (!d || !d.intranet_enabled || (!d.mdns_qr_svg && !d.ip_qr_svg && !d.qr_svg)) {
      if (existing) existing.remove();
      return;
    }
    var el = ensureHost();
    var hasMdns = !!(d.mdns_qr_svg && d.mdns_share_url);
    var hasIp = !!(d.ip_qr_svg && d.ip_share_url);
    var useIp = (state.mode === 'ip' && hasIp) || (!hasMdns && hasIp);
    var qr = useIp ? d.ip_qr_svg : (d.mdns_qr_svg || d.qr_svg || d.ip_qr_svg);
    var shareUrl = useIp ? d.ip_share_url : (d.mdns_share_url || d.share_url || d.ip_share_url);
    var baseUrl = useIp ? (d.ip_base_url || d.lan_base_url) : (d.mdns_base_url || d.ip_base_url || d.lan_base_url);
    var modeLabel = useIp ? 'Direct LAN IP' : ('mDNS \u2022 ' + (d.mdns_hostname || 'machine.local'));
    var tokenMatch = (shareUrl || '').match(/#pair=(.+)$/);
    var rawToken = tokenMatch ? decodeURIComponent(tokenMatch[1]) : '';

    if (state.collapsed) {
      el.innerHTML =
        '<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;">' +
          '<span style="font-size:12.5px;font-weight:700;color:#d4a853;">Phone / Intranet QR Ready</span>' +
          '<button id="rsh-qr-expand" style="padding:5px 10px;border-radius:8px;border:1px solid rgba(212,168,83,0.45);background:rgba(212,168,83,0.14);color:#f3d285;font-size:12px;font-weight:600;cursor:pointer;">Show QR</button>' +
        '</div>';
      el.querySelector('#rsh-qr-expand').onclick = function(){ state.collapsed = false; render(); };
      return;
    }

    var pillBase = 'padding:4px 10px;border-radius:7px;font-size:11.5px;font-weight:700;cursor:pointer;border:1px solid ';
    var mdnsStyle = pillBase + (state.mode === 'mdns' || (!useIp && state.mode !== 'cert') ? 'rgba(212,168,83,0.75);background:rgba(212,168,83,0.22);color:#f3d285;' : '#2b3c54;background:#0d1727;color:#9aa9be;');
    var ipStyle = pillBase + (state.mode === 'ip' ? 'rgba(212,168,83,0.75);background:rgba(212,168,83,0.22);color:#f3d285;' : '#2b3c54;background:#0d1727;color:#9aa9be;');
    var certStyle = pillBase + (state.mode === 'cert' ? 'rgba(56,189,248,0.75);background:rgba(56,189,248,0.18);color:#7dd3fc;' : '#2b3c54;background:#0d1727;color:#9aa9be;');
    var useCert = state.mode === 'cert' && !!(d.trust_qr_svg && d.trust_url);
    if (useCert) {
      qr = d.trust_qr_svg;
      shareUrl = d.trust_url;
      baseUrl = d.trust_url;
      modeLabel = 'HTTPS CA Certificate Setup';
    }
    var modeSwitchHtml =
      '<div style="display:inline-flex;gap:4px;padding:3px;border-radius:9px;background:#08101c;border:1px solid #223249;width:fit-content;flex-wrap:wrap;">' +
        (hasMdns ? '<button id="rsh-mode-mdns" style="' + mdnsStyle + '">mDNS (Default)</button>' : '') +
        (hasIp ? '<button id="rsh-mode-ip" style="' + ipStyle + '">IP Address</button>' : '') +
        (d.trust_qr_svg ? '<button id="rsh-mode-cert" style="' + certStyle + '">HTTPS Cert</button>' : '') +
      '</div>';

    el.innerHTML =
      '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;">' +
        '<div style="font-size:13px;font-weight:700;color:#f3d285;">Phone &amp; Intranet Share (Offline QR)</div>' +
        '<button id="rsh-qr-hide" style="padding:2px 8px;border-radius:6px;border:1px solid #2b3c54;background:transparent;color:#9aa9be;font-size:11px;cursor:pointer;">Hide</button>' +
      '</div>' +
      '<div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap;">' +
        '<div style="background:#fff;padding:6px;border-radius:10px;line-height:0;box-shadow:0 6px 18px rgba(0,0,0,0.35);flex-shrink:0;">' + qr + '</div>' +
        '<div style="flex:1;min-width:175px;display:flex;flex-direction:column;gap:7px;">' +
          modeSwitchHtml +
          '<div style="font-size:12px;color:#9aa9be;line-height:1.45;">' +
            (useCert
              ? '<strong style="color:#7dd3fc;">1-Time HTTPS Certificate Install</strong><br/>Scan on phone to download Roshi Local CA (.mobileconfig / .crt) for padlock HTTPS &amp; PWAs.'
              : '<strong style="color:#e6eef8;">Scan with Phone Camera</strong> (' + modeLabel + ')<br/>100% local QR &bull; pairs via HttpOnly cookie with no query-string token.') +
          '</div>' +
          '<div style="display:flex;gap:6px;flex-wrap:wrap;">' +
            '<button id="rsh-qr-copy-link" style="padding:6px 11px;border-radius:8px;border:none;background:linear-gradient(135deg,#d4a853,#e6c278);color:#08101c;font-size:12px;font-weight:700;cursor:pointer;">' + (useCert ? 'Copy Cert Link' : 'Copy Share Link') + '</button>' +
            (useCert ? '' : '<button id="rsh-qr-copy-tok" style="padding:6px 10px;border-radius:8px;border:1px solid #2b3c54;background:#132035;color:#e6eef8;font-size:12px;font-weight:600;cursor:pointer;">Copy Token</button>') +
          '</div>' +
          '<div style="font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11px;color:#8ea1ba;word-break:break-all;">' + baseUrl + '</div>' +
        '</div>' +
      '</div>';

    el.querySelector('#rsh-qr-hide').onclick = function(){ state.collapsed = true; render(); };
    el.querySelector('#rsh-qr-copy-link').onclick = function(ev){ copyClip(shareUrl, ev.target, 'Link Copied!'); };
    var tcopy = el.querySelector('#rsh-qr-copy-tok');
    if (tcopy) tcopy.onclick = function(ev){ copyClip(rawToken, ev.target, 'Token Copied!'); };
    var bm = el.querySelector('#rsh-mode-mdns');
    var bi = el.querySelector('#rsh-mode-ip');
    var bc = el.querySelector('#rsh-mode-cert');
    if (bm) bm.onclick = function(){ state.mode = 'mdns'; try { window.localStorage.setItem('roshi_lan_share_mode', 'mdns'); } catch (_) {} render(); };
    if (bi) bi.onclick = function(){ state.mode = 'ip'; try { window.localStorage.setItem('roshi_lan_share_mode', 'ip'); } catch (_) {} render(); };
    if (bc) bc.onclick = function(){ state.mode = 'cert'; render(); };
  }

  function refreshShare() {
    fetch('/api/v1/hosting/share', { cache: 'no-store' })
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(d){ state.data = d; render(); })
      .catch(function(){});
  }

  // Intercept POST /api/v1/hosting or /api/v1/servers/.../exposure so toggling Intranet or rotating tokens updates QR immediately
  var origFetch = window.fetch;
  if (typeof origFetch === 'function') {
    window.fetch = function(input, init) {
      var url = typeof input === 'string' ? input : (input && input.url ? input.url : '');
      var method = (init && init.method ? init.method : 'GET').toUpperCase();
      var p = origFetch.apply(this, arguments);
      if (method === 'POST' && (url.indexOf('/api/v1/hosting') !== -1 || url.indexOf('/exposure') !== -1)) {
        p.then(function(){ setTimeout(refreshShare, 150); }).catch(function(){});
      }
      return p;
    };
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', refreshShare);
  } else {
    refreshShare();
  }
})();
</script>"""


def _is_loopback_ip_str(ip: str | None) -> bool:
    import ipaddress

    raw = (ip or "").strip()
    if not raw:
        return False
    if raw.lower() == "localhost":
        return True
    if raw.startswith("::ffff:"):
        raw = raw[len("::ffff:") :]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def _is_loopback_http(client_ip: str | None, headers: Any) -> bool:
    if not _is_loopback_ip_str(client_ip):
        return False
    if headers is not None:
        xff = str(headers.get("X-Forwarded-For") or "").strip()
        xri = str(headers.get("X-Real-IP") or "").strip()
        if xff:
            first_hop = xff.split(",", 1)[0].strip()
            if first_hop and not _is_loopback_ip_str(first_hop):
                return False
        if xri and not _is_loopback_ip_str(xri):
            return False
    return True


def _detect_lan_ipv4s() -> list[str]:
    import ipaddress
    import socket

    nets = (
        ipaddress.IPv4Network("10.0.0.0/8"),
        ipaddress.IPv4Network("172.16.0.0/12"),
        ipaddress.IPv4Network("192.168.0.0/16"),
    )
    found: list[str] = []

    def _add(cand: str) -> None:
        ip = (cand or "").strip()
        if not ip or ip in found:
            return
        try:
            addr = ipaddress.IPv4Address(ip)
            if not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified):
                if any(addr in n for n in nets):
                    found.append(ip)
        except ValueError:
            pass

    for tgt in (("192.0.2.1", 80), ("8.8.8.8", 80)):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(0.2)
            s.connect(tgt)
            _add(s.getsockname()[0])
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            _add(str(info[4][0]))
    except OSError:
        pass
    return found


TRUSTED_TWIN_WEB_DOMAINS: tuple[str, ...] = (
    "bosslibraries.com",
    "precrisis.ai",
    "thewizardnexus.com",
)

_HOST_ONLY_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "/api/v1/hosting",
        "/api/v1/hosting/share",
        "/api/v1/settings",
    }
)

_HOST_ONLY_PREFIXES: tuple[str, ...] = (
    "/api/v1/app/",
    "/api/v1/twin-bridge/",
    "/api/v1/keisaku/",
    "/api/v1/certs/",
    "/api/v1/tls/",
    "/api/v1/allowlist/",
    "/api/v1/daemon/",
    "/api/v1/browser/",
    "/api/v1/hf/",
    "/auth/hf/",
)

_EXT_ORIGIN_RE = re.compile(r"^(chrome|moz)-extension://[a-zA-Z0-9._-]{4,128}$")
_SAFE_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


def _normalize_url_path(path: str) -> str:
    raw = str(path or "/").split("?", 1)[0].strip() or "/"
    clean = re.sub(r"/+", "/", raw)
    if len(clean) > 1:
        clean = clean.rstrip("/")
    return clean or "/"


def _is_rfc1918_ipv4(host: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(str(host or "").strip())
    except ValueError:
        return False
    return ip_obj.version == 4 and ip_obj.is_private and not ip_obj.is_loopback and not ip_obj.is_link_local


def _is_host_only_path(path: str) -> bool:
    clean = _normalize_url_path(path)
    if clean in _HOST_ONLY_EXACT_PATHS:
        return True
    return any(clean == pref.rstrip("/") or clean.startswith(pref) for pref in _HOST_ONLY_PREFIXES)


def parse_host_header(raw_host: str) -> tuple[str, int | None] | None:
    """Parse and validate an HTTP `Host` header into `(lowercase_host, port | None)`."""
    raw = str(raw_host or "").strip()
    if not raw or any(ch in raw for ch in (" ", "\t", "\r", "\n", "@", "/", "\\", "?", "#", ",")):
        return None
    if ".." in raw:
        return None

    port: int | None = None
    if raw.startswith("["):
        end_idx = raw.find("]")
        if end_idx <= 1:
            return None
        inner = raw[1:end_idx]
        rest = raw[end_idx + 1 :]
        try:
            ip_obj = ipaddress.ip_address(inner)
            if ip_obj.version != 6:
                return None
            host_part = ip_obj.compressed.lower()
        except ValueError:
            return None
        if rest:
            if not rest.startswith(":"):
                return None
            p_str = rest[1:]
            if not p_str.isdigit():
                return None
            port = int(p_str)
            if port < 1 or port > 65535:
                return None
        return (host_part, port)

    if ":" in raw:
        if raw.count(":") > 1:
            try:
                ip_obj = ipaddress.ip_address(raw)
                if ip_obj.version == 6:
                    return (ip_obj.compressed.lower(), None)
            except ValueError:
                return None
            return None
        host_part, p_str = raw.split(":", 1)
        if not p_str.isdigit():
            return None
        port = int(p_str)
        if port < 1 or port > 65535:
            return None
    else:
        host_part = raw

    host_part = host_part.lower().rstrip(".")
    if not host_part:
        return None
    try:
        ip_obj = ipaddress.ip_address(host_part)
        return (ip_obj.compressed.lower(), port)
    except ValueError:
        pass
    if not _SAFE_DNS_LABEL_RE.match(host_part):
        return None
    return (host_part, port)


def is_loopback_hostname(hostname: str) -> bool:
    """Return True if *hostname* resolves purely to local loopback (`127.0.0.1`, `localhost`, `::1`, `*.localhost`)."""
    h = str(hostname or "").strip().lower().rstrip(".")
    if h in ("127.0.0.1", "localhost", "::1"):
        return True
    if h.endswith(".localhost") and bool(_SAFE_DNS_LABEL_RE.match(h)):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def is_trusted_twin_web_origin(origin: str) -> bool:
    """Return True iff *origin* is an exact `https://` origin for trusted TWiN domains or their subdomains."""
    raw = str(origin or "").strip()
    if not raw or raw.lower() == "null":
        return False
    if any(ch in raw for ch in (" ", "\t", "\r", "\n", "@", "\\")):
        return False
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError:
        return False
    if (parsed.scheme or "").lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path != "" or parsed.query != "" or parsed.fragment != "":
        return False
    if port is not None and port != 443:
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host or host.endswith(".") or ".." in host or not _SAFE_DNS_LABEL_RE.match(host):
        return False
    return any(host == dom or host.endswith(f".{dom}") for dom in TRUSTED_TWIN_WEB_DOMAINS)


def _matches_local_service_hostname(
    hostname: str,
    *,
    local_hostname: str = "",
    mdns_hostname: str = "",
    registered_hosts: Iterable[str] = (),
) -> bool:
    h = str(hostname or "").strip().lower().rstrip(".")
    if not h:
        return False
    allowed: set[str] = set()
    lh = str(local_hostname or "").strip().lower().rstrip(".")
    if lh:
        allowed.add(lh)
        if lh.endswith(".local"):
            allowed.add(f"{lh[:-6]}.localhost")
        detected_mdns = detect_mdns_hostname(lh).strip().lower().rstrip(".")
        if detected_mdns:
            allowed.add(detected_mdns)
            if detected_mdns.endswith(".local"):
                allowed.add(f"{detected_mdns[:-6]}.localhost")
    mh = str(mdns_hostname or "").strip().lower().rstrip(".")
    if mh:
        allowed.add(mh)
        if mh.endswith(".local"):
            allowed.add(f"{mh[:-6]}.localhost")
    for item in registered_hosts or ():
        item_clean = str(item or "").strip().lower().rstrip(".")
        if item_clean:
            allowed.add(item_clean)
            if item_clean.endswith(".local"):
                allowed.add(f"{item_clean[:-6]}.localhost")
    if h in allowed:
        return True
    if lh and h.endswith(f".{lh}"):
        return True
    if lh and lh.endswith(".local") and h.endswith(f".{lh[:-6]}.localhost"):
        return True
    return False


def is_allowed_host_header(
    host_header: str,
    *,
    local_hostname: str = "",
    mdns_hostname: str = "",
    registered_hosts: Iterable[str] = (),
    intranet_enabled: bool = False,
    lan_ips: Iterable[str] = (),
) -> bool:
    """Validate `Host` header against loopback, registered `.local`/`.localhost`, and enabled LAN IPs (anti-DNS-rebinding)."""
    parsed = parse_host_header(host_header)
    if parsed is None:
        return False
    host, _port = parsed
    if host in ("127.0.0.1", "localhost", "::1"):
        return True
    try:
        if ipaddress.ip_address(host).is_loopback:
            return True
    except ValueError:
        pass
    clean_registered = {
        str(item or "").strip().lower().rstrip(".")
        for item in (registered_hosts or ())
        if str(item or "").strip()
    }
    if host in clean_registered:
        return True
    if host.endswith((".local", ".localhost")):
        return _matches_local_service_hostname(
            host,
            local_hostname=local_hostname,
            mdns_hostname=mdns_hostname,
            registered_hosts=registered_hosts,
        )
    if intranet_enabled:
        clean_ips = {str(ip or "").strip().lower() for ip in (lan_ips or ()) if ip}
        if host in clean_ips or _is_rfc1918_ipv4(host):
            return True
    return False


def is_allowed_request_origin(
    origin: str,
    *,
    path: str = "",
    local_hostname: str = "",
    mdns_hostname: str = "",
    registered_hosts: Iterable[str] = (),
    intranet_enabled: bool = False,
    lan_ips: Iterable[str] = (),
    allow_trusted_web_origins: bool = True,
    allow_extension_origins_on_twin_bridge: bool = False,
) -> bool:
    """Return True if *origin* is allowlisted for the target *path* and hosting mode."""
    raw = str(origin or "").strip()
    if not raw or raw.lower() == "null":
        return False
    if any(ch in raw for ch in (" ", "\t", "\r", "\n", "@", "\\")):
        return False
    norm_path = _normalize_url_path(path)
    if _EXT_ORIGIN_RE.match(raw):
        return bool(
            allow_extension_origins_on_twin_bridge
            and (norm_path == "/api/v1/twin-bridge" or norm_path.startswith("/api/v1/twin-bridge/"))
        )
    if is_trusted_twin_web_origin(raw):
        if not allow_trusted_web_origins or _is_host_only_path(path):
            return False
        return True
    try:
        parsed = urllib.parse.urlsplit(raw)
        _ = parsed.port
    except ValueError:
        return False
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path != "" or parsed.query != "" or parsed.fragment != "":
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    return is_allowed_host_header(
        host,
        local_hostname=local_hostname,
        mdns_hostname=mdns_hostname,
        registered_hosts=registered_hosts,
        intranet_enabled=intranet_enabled,
        lan_ips=lan_ips,
    )


def _extract_referer_origin(referer: str) -> str | None:
    raw = str(referer or "").strip()
    if not raw or any(ch in raw for ch in (" ", "\t", "\r", "\n", "\\")):
        return None
    try:
        parsed = urllib.parse.urlsplit(raw)
        _ = parsed.port
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not parsed.netloc or not parsed.hostname:
        return None
    return f"{scheme}://{parsed.netloc}"


def evaluate_http_security(
    method: str,
    path: str,
    headers: Mapping[str, Any],
    *,
    client_ip: str = "127.0.0.1",  # noqa: ARG001
    local_hostname: str = "",
    mdns_hostname: str = "",
    registered_hosts: Iterable[str] = (),
    intranet_enabled: bool = False,
    lan_ips: Iterable[str] = (),
    allow_trusted_web_origins: bool = True,
    allow_extension_origins_on_twin_bridge: bool = False,
    allow_non_json_paths: Iterable[str] = (),
) -> dict[str, Any]:
    """Evaluate Host DNS-rebinding guard (421), Sec-Fetch-Site/Origin/Referer CSRF lockdown (403), Content-Type CSRF (415), and CORS/PNA preflights."""
    m_upper = str(method or "GET").strip().upper()
    clean_path = str(path or "/").split("?", 1)[0] or "/"
    norm_path = _normalize_url_path(clean_path)
    clean_non_json_paths = {_normalize_url_path(p) for p in (allow_non_json_paths or ()) if p}

    def _get_hdr(name: str) -> str:
        try:
            return str(headers.get(name) or "").strip()
        except Exception:
            return ""

    def _blocked(status: int, message: str) -> dict[str, Any]:
        return {
            "allowed": False,
            "handled": True,
            "status": status,
            "error": message,
            "cors_origin": None,
            "preflight_headers": {},
        }

    host_hdr = _get_hdr("Host")
    if not is_allowed_host_header(
        host_hdr,
        local_hostname=local_hostname,
        mdns_hostname=mdns_hostname,
        registered_hosts=registered_hosts,
        intranet_enabled=intranet_enabled,
        lan_ips=lan_ips,
    ):
        return _blocked(421, "Misdirected Request: untrusted Host header (DNS rebinding protection).")

    origin = _get_hdr("Origin")
    referer = _get_hdr("Referer")
    sec_fetch_site = _get_hdr("Sec-Fetch-Site").lower()
    sec_fetch_mode = _get_hdr("Sec-Fetch-Mode").lower()
    origin_allowed = (
        is_allowed_request_origin(
            origin,
            path=clean_path,
            local_hostname=local_hostname,
            mdns_hostname=mdns_hostname,
            registered_hosts=registered_hosts,
            intranet_enabled=intranet_enabled,
            lan_ips=lan_ips,
            allow_trusted_web_origins=allow_trusted_web_origins,
            allow_extension_origins_on_twin_bridge=allow_extension_origins_on_twin_bridge,
        )
        if origin
        else False
    )

    if m_upper == "OPTIONS":
        if origin:
            if not origin_allowed:
                return _blocked(403, "Forbidden: CORS/PNA origin is not allowlisted.")
            preflight = {
                "Access-Control-Allow-Origin": origin,
                "Vary": "Origin",
                "Access-Control-Allow-Private-Network": "true",
                "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
                "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Roshi-Token",
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Max-Age": "300",
            }
            return {
                "allowed": True,
                "handled": True,
                "status": 204,
                "error": "",
                "cors_origin": origin,
                "preflight_headers": preflight,
            }
        if _get_hdr("Access-Control-Request-Private-Network").lower() == "true":
            return _blocked(403, "Forbidden: Private Network Access preflight requires an allowlisted Origin.")
        return {
            "allowed": True,
            "handled": True,
            "status": 405,
            "error": "",
            "cors_origin": None,
            "preflight_headers": {},
        }

    is_mutation = m_upper in ("POST", "PUT", "PATCH", "DELETE")
    is_api_or_sensitive = clean_path.startswith("/api/") or _is_host_only_path(clean_path)

    if origin and not origin_allowed:
        return _blocked(403, "Forbidden: untrusted Origin header.")

    if not origin and referer and (is_mutation or is_api_or_sensitive):
        ref_origin = _extract_referer_origin(referer)
        if not ref_origin or not is_allowed_request_origin(
            ref_origin,
            path=clean_path,
            local_hostname=local_hostname,
            mdns_hostname=mdns_hostname,
            registered_hosts=registered_hosts,
            intranet_enabled=intranet_enabled,
            lan_ips=lan_ips,
            allow_trusted_web_origins=allow_trusted_web_origins,
            allow_extension_origins_on_twin_bridge=allow_extension_origins_on_twin_bridge,
        ):
            return _blocked(403, "Forbidden: untrusted Referer header.")

    if sec_fetch_site == "cross-site" and not (origin and origin_allowed):
        is_safe_top_level_nav = (
            m_upper in ("GET", "HEAD")
            and sec_fetch_mode == "navigate"
            and not is_api_or_sensitive
            and not is_mutation
        )
        if not is_safe_top_level_nav:
            return _blocked(403, "Forbidden: cross-site request blocked.")

    if m_upper in ("POST", "PUT", "PATCH"):
        raw_ct = _get_hdr("Content-Type").split(";", 1)[0].strip().lower()
        raw_len = _get_hdr("Content-Length")
        try:
            content_len = int(raw_len) if raw_len else 0
        except ValueError:
            return _blocked(400, "Invalid Content-Length header.")
        if content_len < 0:
            return _blocked(400, "Invalid negative Content-Length header.")
        has_body = content_len > 0 or ("chunked" in _get_hdr("Transfer-Encoding").lower())
        is_non_json_allowed = norm_path in clean_non_json_paths and (
            raw_ct.startswith("audio/") or raw_ct == "application/octet-stream"
        )
        if raw_ct and raw_ct != "application/json" and not is_non_json_allowed:
            return _blocked(415, "Unsupported Media Type: JSON mutation endpoints require Content-Type: application/json.")
        if not raw_ct and has_body:
            return _blocked(415, "Unsupported Media Type: request body requires Content-Type: application/json.")

    return {
        "allowed": True,
        "handled": False,
        "status": 200,
        "error": "",
        "cors_origin": origin if (origin and origin_allowed) else None,
        "preflight_headers": {},
    }


def write_security_response(
    handler: Any,
    sec: Mapping[str, Any],
    *,
    method: str = "GET",
) -> bool:
    """Apply `evaluate_http_security` result to a `BaseHTTPRequestHandler`; returns True if allowed to proceed."""
    handler._rsh_cors_origin = None
    handler._rsh_cors_injected = False
    if not sec["allowed"]:
        status = int(sec["status"])
        if str(method or "").strip().upper() == "HEAD":
            handler._rsh_cors_injected = True
            handler.send_response(status)
            handler.send_header("Content-Length", "0")
            handler.send_header("Cache-Control", "no-store")
            handler.send_header("X-Content-Type-Options", "nosniff")
            handler.end_headers()
        else:
            raw = json.dumps({"error": sec["error"]}).encode("utf-8")
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json; charset=utf-8")
            handler.send_header("Content-Length", str(len(raw)))
            handler.send_header("Cache-Control", "no-store")
            handler.send_header("X-Content-Type-Options", "nosniff")
            handler.end_headers()
            if raw:
                handler.wfile.write(raw)
        return False
    if sec["handled"]:
        handler._rsh_cors_injected = True
        status = int(sec["status"])
        handler.send_response(status)
        if status == 204:
            for hk, hv in dict(sec["preflight_headers"]).items():
                handler.send_header(hk, hv)
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return False
    handler._rsh_cors_origin = sec["cors_origin"]
    return True


def enforce_handler_http_security(
    handler: Any,
    method: str,
    path: str,
    *,
    local_hostname: str,
    mdns_hostname: str = "",
    registered_hosts: Iterable[str] = (),
    intranet_enabled: bool = False,
    lan_ips: Iterable[str] = (),
    allow_trusted_web_origins: bool = True,
    allow_extension_origins_on_twin_bridge: bool = False,
    allow_non_json_paths: Iterable[str] = (),
) -> bool:
    """Enforce `evaluate_http_security` directly on a native handler unless already checked by `LanShareWrappedHandler`."""
    if getattr(handler, "_rsh_security_checked", False):
        return True
    client_ip = (
        str(handler.client_address[0] or "127.0.0.1")
        if getattr(handler, "client_address", None)
        else "127.0.0.1"
    )
    sec = evaluate_http_security(
        method,
        path,
        handler.headers,
        client_ip=client_ip,
        local_hostname=local_hostname,
        mdns_hostname=mdns_hostname,
        registered_hosts=registered_hosts,
        intranet_enabled=intranet_enabled,
        lan_ips=lan_ips,
        allow_trusted_web_origins=allow_trusted_web_origins,
        allow_extension_origins_on_twin_bridge=allow_extension_origins_on_twin_bridge,
        allow_non_json_paths=allow_non_json_paths,
    )
    return write_security_response(handler, sec, method=method)


def wrap_handler_with_lan_share(
    handler_cls: type,
    *,
    service_name: str,
    local_hostname: str,
    get_state_fn: Any,
    allow_trusted_web_origins: bool = True,
    allow_extension_origins_on_twin_bridge: bool = False,
    allow_non_json_paths: Iterable[str] = (),
) -> type:
    """Wrap any stdlib `BaseHTTPRequestHandler` subclass with universal offline QR, HttpOnly cookie LAN sharing, and HTTP security guards.

    `get_state_fn(handler)` must return a dict:
      {"intranet_enabled": bool, "require_auth": bool, "bearer_token": str, "port": int, "lan_ips": list[str] (optional)}
    """
    import io

    class LanShareWrappedHandler(handler_cls):  # type: ignore[valid-type, misc]
        def _rsh_state(self) -> dict[str, Any]:
            try:
                st = get_state_fn(self) or {}
            except Exception:
                st = {}
            try:
                bound_port = int(self.server.server_address[1])
                if bound_port > 0:
                    st["port"] = bound_port
            except Exception:
                if not st.get("port"):
                    st["port"] = 0
            if not st.get("lan_ips"):
                st["lan_ips"] = _detect_lan_ipv4s()
            return st

        def _rsh_send_raw(
            self,
            status: int,
            body: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _rsh_send_json(self, obj: Any, status: int = 200, extra_headers: dict[str, str] | None = None) -> None:
            self._rsh_send_raw(status, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8", extra_headers)

        def _rsh_hydrate_cookie_auth(self, st: dict[str, Any]) -> None:
            """If request carries a valid `roshi_lan_session` cookie or `X-Roshi-Token`, hydrate Authorization Bearer header."""
            tok = str(st.get("bearer_token") or "").strip()
            if not tok:
                return
            if self.headers.get("Authorization"):
                return
            x_tok = str(self.headers.get("X-Roshi-Token") or "").strip()
            if x_tok and hmac.compare_digest(x_tok, tok):
                try:
                    self.headers["Authorization"] = f"Bearer {tok}"
                except Exception:
                    pass
                return
            if verify_session_cookie_header(self.headers.get("Cookie", ""), tok):
                try:
                    self.headers["Authorization"] = f"Bearer {tok}"
                except Exception:
                    pass

        def send_response(self, code: int, message: str | None = None) -> None:
            self._rsh_nosniff_sent = False
            super().send_response(code, message)

        def send_header(self, keyword: str, value: str) -> None:
            if str(keyword or "").strip().lower() == "x-content-type-options":
                self._rsh_nosniff_sent = True
            super().send_header(keyword, value)

        def end_headers(self) -> None:
            if not getattr(self, "_rsh_capturing_html", False):
                if not getattr(self, "_rsh_nosniff_sent", False):
                    self._rsh_nosniff_sent = True
                    self.send_header("X-Content-Type-Options", "nosniff")
                if (
                    not getattr(self, "_rsh_cors_injected", False)
                    and getattr(self, "_rsh_cors_origin", None)
                ):
                    self._rsh_cors_injected = True
                    self.send_header("Access-Control-Allow-Origin", str(self._rsh_cors_origin))
                    self.send_header("Vary", "Origin")
                    self.send_header("Access-Control-Allow-Credentials", "true")
            super().end_headers()

        def _rsh_enforce_security(self, method: str, path: str, st: dict[str, Any]) -> bool:
            self._rsh_security_checked = False
            client_ip = (
                str(self.client_address[0] or "127.0.0.1")
                if getattr(self, "client_address", None)
                else "127.0.0.1"
            )
            sec = evaluate_http_security(
                method,
                path,
                self.headers,
                client_ip=client_ip,
                local_hostname=local_hostname,
                mdns_hostname=str(st.get("mdns_hostname") or ""),
                registered_hosts=list(st.get("registered_hosts") or ()),
                intranet_enabled=bool(st.get("intranet_enabled")),
                lan_ips=list(st.get("lan_ips") or ()),
                allow_trusted_web_origins=allow_trusted_web_origins,
                allow_extension_origins_on_twin_bridge=allow_extension_origins_on_twin_bridge,
                allow_non_json_paths=allow_non_json_paths,
            )
            allowed = write_security_response(self, sec, method=method)
            if allowed:
                self._rsh_security_checked = True
            return allowed

        def do_OPTIONS(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            st = self._rsh_state()
            self._rsh_enforce_security("OPTIONS", path, st)

        def do_HEAD(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            st = self._rsh_state()
            if not self._rsh_enforce_security("HEAD", path, st):
                return
            try:
                self._rsh_hydrate_cookie_auth(st)
                if hasattr(super(), "do_HEAD"):
                    super().do_HEAD()
                else:
                    self._rsh_cors_injected = True
                    self.send_response(405)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
            finally:
                self._rsh_security_checked = False

        def do_PUT(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            st = self._rsh_state()
            if not self._rsh_enforce_security("PUT", path, st):
                return
            try:
                self._rsh_hydrate_cookie_auth(st)
                if hasattr(super(), "do_PUT"):
                    super().do_PUT()
                else:
                    self._rsh_send_json({"error": "Method not allowed"}, status=405)
            finally:
                self._rsh_security_checked = False

        def do_PATCH(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            st = self._rsh_state()
            if not self._rsh_enforce_security("PATCH", path, st):
                return
            try:
                self._rsh_hydrate_cookie_auth(st)
                if hasattr(super(), "do_PATCH"):
                    super().do_PATCH()
                else:
                    self._rsh_send_json({"error": "Method not allowed"}, status=405)
            finally:
                self._rsh_security_checked = False

        def do_DELETE(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            st = self._rsh_state()
            if not self._rsh_enforce_security("DELETE", path, st):
                return
            try:
                if path == "/api/v1/hosting/session":
                    self._rsh_send_json(
                        {"status": "signed_out"},
                        extra_headers={"Set-Cookie": build_clear_session_cookie_header()},
                    )
                    return
                self._rsh_hydrate_cookie_auth(st)
                if hasattr(super(), "do_DELETE"):
                    super().do_DELETE()
                else:
                    self._rsh_send_json({"error": "Method not allowed"}, status=405)
            finally:
                self._rsh_security_checked = False

        def do_POST(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            st = self._rsh_state()
            if not self._rsh_enforce_security("POST", path, st):
                return
            try:
                if path == "/api/v1/hosting/session":
                    is_local = _is_loopback_http(self.client_address[0], self.headers)
                    if not is_local and not st.get("intranet_enabled"):
                        self._rsh_send_json({"error": "Service is in local_only mode; LAN access is disabled."}, status=403)
                        return
                    length = int(self.headers.get("Content-Length") or "0")
                    raw = self.rfile.read(min(length, 65536)) if length > 0 else b""
                    try:
                        body = json.loads(raw.decode("utf-8", errors="replace")) if raw.strip() else {}
                    except Exception:
                        body = {}
                    expected = str(st.get("bearer_token") or "").strip()
                    provided = str(body.get("token") or "").strip() if isinstance(body, dict) else ""
                    auth_hdr = str(self.headers.get("Authorization") or "").strip()
                    if not provided and auth_hdr.lower().startswith("bearer "):
                        provided = auth_hdr[7:].strip()
                    if not expected or not provided or not hmac.compare_digest(provided, expected):
                        self._rsh_send_json({"error": "Invalid Intranet access token."}, status=401)
                        return
                    is_https = str(self.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https"
                    self._rsh_send_json(
                        {"status": "ok", "paired": True},
                        extra_headers={"Set-Cookie": build_session_set_cookie_header(expected, secure=is_https)},
                    )
                    return
                self._rsh_hydrate_cookie_auth(st)
                super().do_POST()
            finally:
                self._rsh_security_checked = False

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            st = self._rsh_state()
            if not self._rsh_enforce_security("GET", path, st):
                return
            try:
                if path == "/api/v1/hosting/share":
                    if not _is_loopback_http(self.client_address[0], self.headers):
                        self._rsh_send_json({"error": "LAN QR/share links are restricted to the host machine."}, status=403)
                        return
                    payload = build_lan_share_payload(
                        service_name=service_name,
                        local_hostname=local_hostname,
                        port=int(st.get("port") or 0),
                        lan_ips=list(st.get("lan_ips") or []),
                        bearer_token=str(st.get("bearer_token") or ""),
                        intranet_enabled=bool(st.get("intranet_enabled")),
                    )
                    self._rsh_send_json(payload)
                    return

                self._rsh_hydrate_cookie_auth(st)

                if path in ("/", "/index.html"):
                    is_local = _is_loopback_http(self.client_address[0], self.headers)
                    if not is_local:
                        if not st.get("intranet_enabled"):
                            self._rsh_send_json({"error": "Service is in local_only mode; LAN access is disabled."}, status=403)
                            return
                        expected = str(st.get("bearer_token") or "").strip()
                        if st.get("require_auth", True) and expected and not verify_bearer_or_cookie(self.headers, expected):
                            gate = render_lan_signin_gate_html(service_name, canonical_hostname=local_hostname)
                            self._rsh_send_raw(200, gate, "text/html; charset=utf-8")
                            return

                    # Buffer root HTML response cleanly so we can inject LAN_SHARE_WIDGET_SCRIPT with exact Content-Length
                    captured_status: list[tuple[int, str | None]] = []
                    captured_headers: list[tuple[str, str]] = []
                    buf = io.BytesIO()
                    orig_wfile = self.wfile
                    orig_send_response = self.send_response
                    orig_send_header = self.send_header
                    orig_end_headers = self.end_headers

                    def _cap_resp(code: int, message: str | None = None) -> None:
                        captured_status.append((code, message))

                    def _cap_hdr(keyword: str, value: str) -> None:
                        captured_headers.append((keyword, value))

                    def _cap_end() -> None:
                        return

                    self._rsh_capturing_html = True
                    self.wfile = buf  # type: ignore[assignment]
                    self.send_response = _cap_resp  # type: ignore[assignment]
                    self.send_header = _cap_hdr  # type: ignore[assignment]
                    self.end_headers = _cap_end  # type: ignore[assignment]
                    try:
                        super().do_GET()
                    finally:
                        self._rsh_capturing_html = False
                        self.wfile = orig_wfile
                        self.send_response = orig_send_response
                        self.send_header = orig_send_header
                        self.end_headers = orig_end_headers

                    raw_body = buf.getvalue()
                    code = captured_status[0][0] if captured_status else 200
                    msg = captured_status[0][1] if captured_status else None
                    ctype = ""
                    for k, v in captured_headers:
                        if k.lower() == "content-type":
                            ctype = v.lower()
                            break
                    if "text/html" in ctype and b"</body>" in raw_body and b"roshi-lan-qr-widget" not in raw_body and b"hosting-share-box" not in raw_body:
                        raw_body = raw_body.replace(b"</body>", LAN_SHARE_WIDGET_SCRIPT.encode("utf-8") + b"\n</body>", 1)

                    orig_send_response(code, msg)
                    for k, v in captured_headers:
                        if k.lower() == "content-length":
                            continue
                        orig_send_header(k, v)
                    orig_send_header("Content-Length", str(len(raw_body)))
                    orig_end_headers()
                    orig_wfile.write(raw_body)
                    return

                super().do_GET()
            finally:
                self._rsh_security_checked = False

    LanShareWrappedHandler.__name__ = f"LanShare_{handler_cls.__name__}"
    return LanShareWrappedHandler


