"""Cross-OS Process Identity & Native Launcher Branding for Roshi MCPs.

Gives every running Roshi MCP its own human-readable name and custom Roshi icon in OS
process monitors instead of generic `Python` rows:
  - Windows Task Manager (Processes & Details): creates a tiny (~104 KB) per-MCP launcher
    `<venv>/Scripts/<plugin_id>.exe` copied from base `python.exe` (eliminating the extra
    0.6 MB `venvlauncher.exe` double-process!) and stamps Win32 `VS_VERSION_INFO`
    (`FileDescription = "Roshi's Environment MCP"`, `ProductName`, `CompanyName`) plus
    multi-size `RT_ICON` / `RT_GROUP_ICON` directly from `assets/logo.png` using pure
    Win32 `kernel32` `BeginUpdateResourceW` / `UpdateResourceW` / `EndUpdateResourceW`.
  - Linux (`htop`, `top`, `ps`): creates `<venv>/bin/<plugin_id>` symlink and calls
    `prctl(PR_SET_NAME, ...)` (and `setproctitle` when installed).
  - macOS (`htop`, `ps`, Activity Monitor): creates `<venv>/bin/<plugin_id>` symlink and
    calls `setproctitle` when installed.

Zero mandatory third-party dependencies (100% Python stdlib; uses Pillow for crisp
16/24/32/48/256px ICO mipmaps when available, falling back cleanly to PNG-in-ICO).
"""

from __future__ import annotations

import ctypes
import io
import json
import os
import re
import shutil
import struct
import sys
from pathlib import Path
from typing import Any

# Win32 Resource Type constants
_RT_ICON = 3
_RT_GROUP_ICON = 14
_RT_VERSION = 16
_LANG_EN_US = 0x0409
_LANG_NEUTRAL = 0x0000
_LOAD_LIBRARY_AS_DATAFILE = 0x00000002


def _parse_version_quad(version: str) -> tuple[int, int, int, int]:
    nums = [int(x) for x in re.findall(r"\d+", version or "0.1.0")[:4]]
    while len(nums) < 4:
        nums.append(0)
    return (nums[0] & 0xFFFF, nums[1] & 0xFFFF, nums[2] & 0xFFFF, nums[3] & 0xFFFF)


def _pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data + (b"\x00" * (4 - rem) if rem else b"")


def _vs_block(key: str, value: bytes, wtype: int, children: list[bytes] | None = None, val_len_override: int | None = None) -> bytes:
    key_bytes = (key + "\x00").encode("utf-16le")
    header_plus_key = _pad4(struct.pack("<HHH", 0, 0, wtype) + key_bytes)
    body = header_plus_key + value
    if children:
        body = _pad4(body)
        for idx, ch in enumerate(children):
            body += ch
            if idx < len(children) - 1:
                body = _pad4(body)
    wlen = len(body)
    wval = val_len_override if val_len_override is not None else len(value)
    return struct.pack("<HHH", wlen, wval, wtype) + body[6:]


def _vs_string(key: str, val: str) -> bytes:
    val_bytes = (val + "\x00").encode("utf-16le")
    # For String structures (wType=1), wValueLength is in WORDs (UTF-16 code units incl. NUL)
    return _vs_block(key, val_bytes, wtype=1, val_len_override=len(val) + 1)


def build_vs_version_info_bytes(
    *,
    file_description: str,
    product_name: str,
    company_name: str = "RIAEvangelist (Roshi)",
    internal_name: str = "",
    original_filename: str = "",
    version: str = "0.1.0",
) -> bytes:
    """Build a standards-compliant Win32 VS_VERSION_INFO binary resource block."""
    v0, v1, v2, v3 = _parse_version_quad(version)
    ver_str = f"{v0}.{v1}.{v2}.{v3}"
    fixed = struct.pack(
        "<13I",
        0xFEEF04BD,  # dwSignature
        0x00010000,  # dwStrucVersion
        (v0 << 16) | v1,  # dwFileVersionMS
        (v2 << 16) | v3,  # dwFileVersionLS
        (v0 << 16) | v1,  # dwProductVersionMS
        (v2 << 16) | v3,  # dwProductVersionLS
        0x0000003F,  # dwFileFlagsMask
        0x00000000,  # dwFileFlags
        0x00040004,  # dwFileOS = VOS_NT_WINDOWS32
        0x00000001,  # dwFileType = VFT_APP
        0x00000000,  # dwFileSubtype
        0x00000000,  # dwFileDateMS
        0x00000000,  # dwFileDateLS
    )
    entries = [
        _vs_string("CompanyName", company_name),
        _vs_string("FileDescription", file_description),
        _vs_string("FileVersion", ver_str),
        _vs_string("InternalName", internal_name or original_filename),
        _vs_string("OriginalFilename", original_filename),
        _vs_string("ProductName", product_name),
        _vs_string("ProductVersion", ver_str),
    ]
    string_table = _vs_block("040904b0", b"", wtype=1, children=entries, val_len_override=0)
    string_file_info = _vs_block("StringFileInfo", b"", wtype=1, children=[string_table], val_len_override=0)

    translation_val = struct.pack("<HH", 0x0409, 0x04B0)
    var_block = _vs_block("Translation", translation_val, wtype=0, val_len_override=len(translation_val))
    var_file_info = _vs_block("VarFileInfo", b"", wtype=1, children=[var_block], val_len_override=0)

    return _vs_block(
        "VS_VERSION_INFO",
        fixed,
        wtype=0,
        children=[string_file_info, var_file_info],
        val_len_override=len(fixed),
    )


def build_ico_frames_from_png(png_path: Path) -> list[tuple[int, int, bytes]]:
    """Build multi-size RGBA PNG frames (16, 24, 32, 48, 256) for crisp Windows Task Manager icons."""
    if not png_path or not png_path.exists():
        return []
    raw_png = png_path.read_bytes()
    if not raw_png.startswith(b"\x89PNG\r\n\x1a\n"):
        return []
    try:
        from PIL import Image

        im = Image.open(io.BytesIO(raw_png)).convert("RGBA")
        frames: list[tuple[int, int, bytes]] = []
        for size in (16, 24, 32, 48, 256):
            resized = im.resize((size, size), Image.Resampling.LANCZOS)
            buf = io.BytesIO()
            resized.save(buf, format="PNG", optimize=True)
            frames.append((size, size, buf.getvalue()))
        return frames
    except Exception:
        # Pure-stdlib fallback: Windows Vista+ natively supports PNG-encoded 256x256 RT_ICON frames
        return [(256, 256, raw_png)]


def _enum_existing_res_ids_and_langs(exe_path: Path, res_types: tuple[int, ...]) -> list[tuple[int, int, int]]:
    """Return list of (res_type, res_id, lang_id) for existing integer resources in a PE file."""
    found: list[tuple[int, int, int]] = []
    if sys.platform != "win32":
        return found
    k32 = ctypes.windll.kernel32
    k32.LoadLibraryExW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
    k32.LoadLibraryExW.restype = ctypes.c_void_p
    k32.FreeLibrary.argtypes = [ctypes.c_void_p]
    k32.FreeLibrary.restype = ctypes.c_int

    hmod = k32.LoadLibraryExW(str(exe_path), None, _LOAD_LIBRARY_AS_DATAFILE)
    if not hmod:
        return found

    ENUM_NAME_CB = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
    ENUM_LANG_CB = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint16, ctypes.c_void_p)

    k32.EnumResourceNamesW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ENUM_NAME_CB, ctypes.c_void_p]
    k32.EnumResourceNamesW.restype = ctypes.c_int
    k32.EnumResourceLanguagesW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ENUM_LANG_CB, ctypes.c_void_p]
    k32.EnumResourceLanguagesW.restype = ctypes.c_int

    try:
        for rtype in res_types:
            names: list[int] = []

            def _on_name(_hm: Any, _rt: Any, rname: Any, _lp: Any) -> int:
                val = int(rname or 0)
                if 0 < val < 0x10000:
                    names.append(val)
                return 1

            k32.EnumResourceNamesW(hmod, ctypes.c_void_p(rtype), ENUM_NAME_CB(_on_name), None)
            for rid in names:
                def _on_lang(_hm: Any, _rt: Any, _rn: Any, lang: int, _lp: Any) -> int:
                    found.append((rtype, rid, int(lang)))
                    return 1

                k32.EnumResourceLanguagesW(
                    hmod,
                    ctypes.c_void_p(rtype),
                    ctypes.c_void_p(rid),
                    ENUM_LANG_CB(_on_lang),
                    None,
                )
    finally:
        k32.FreeLibrary(hmod)
    return found


def stamp_windows_exe_identity(
    exe_path: Path,
    *,
    display_name: str,
    icon_png_path: Path | None = None,
    version: str = "0.1.0",
    internal_name: str = "",
    original_filename: str = "",
) -> bool:
    """Stamp Win32 FileDescription, ProductName, and custom RT_ICON/RT_GROUP_ICON onto a Windows .exe."""
    if sys.platform != "win32" or not exe_path.exists():
        return False

    existing = _enum_existing_res_ids_and_langs(exe_path, (_RT_ICON, _RT_GROUP_ICON, _RT_VERSION))
    frames = build_ico_frames_from_png(icon_png_path) if icon_png_path else []
    ver_bytes = build_vs_version_info_bytes(
        file_description=display_name,
        product_name=display_name,
        internal_name=internal_name or exe_path.stem,
        original_filename=original_filename or exe_path.name,
        version=version,
    )

    k32 = ctypes.windll.kernel32
    k32.BeginUpdateResourceW.argtypes = [ctypes.c_wchar_p, ctypes.c_int]
    k32.BeginUpdateResourceW.restype = ctypes.c_void_p
    k32.UpdateResourceW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint16, ctypes.c_void_p, ctypes.c_uint32]
    k32.UpdateResourceW.restype = ctypes.c_int
    k32.EndUpdateResourceW.argtypes = [ctypes.c_void_p, ctypes.c_int]
    k32.EndUpdateResourceW.restype = ctypes.c_int

    handle = k32.BeginUpdateResourceW(str(exe_path), 0)
    if not handle:
        return False

    ok = True
    try:
        # 1. Remove old Python icon & version resources (preserving RT_MANIFEST untouched!)
        for rtype, rid, lang in existing:
            if rtype in (_RT_ICON, _RT_GROUP_ICON) and not frames:
                continue
            k32.UpdateResourceW(handle, ctypes.c_void_p(rtype), ctypes.c_void_p(rid), lang, None, 0)

        # 2. Write fresh custom RT_ICON + RT_GROUP_ICON
        if frames:
            grp_header = struct.pack("<HHH", 0, 1, len(frames))
            grp_entries = bytearray()
            for idx, (w, h, png_data) in enumerate(frames, start=1):
                buf = ctypes.create_string_buffer(png_data, len(png_data))
                if not k32.UpdateResourceW(
                    handle,
                    ctypes.c_void_p(_RT_ICON),
                    ctypes.c_void_p(idx),
                    _LANG_NEUTRAL,
                    buf,
                    len(png_data),
                ):
                    ok = False
                bw = 0 if w >= 256 else w
                bh = 0 if h >= 256 else h
                grp_entries.extend(struct.pack("<BBBBHHIH", bw, bh, 0, 0, 1, 32, len(png_data), idx))
            grp_blob = grp_header + bytes(grp_entries)
            gbuf = ctypes.create_string_buffer(grp_blob, len(grp_blob))
            if not k32.UpdateResourceW(
                handle,
                ctypes.c_void_p(_RT_GROUP_ICON),
                ctypes.c_void_p(1),
                _LANG_NEUTRAL,
                gbuf,
                len(grp_blob),
            ):
                ok = False

        # 3. Write fresh VS_VERSION_INFO (FileDescription shows in Windows Task Manager!)
        vbuf = ctypes.create_string_buffer(ver_bytes, len(ver_bytes))
        if not k32.UpdateResourceW(
            handle,
            ctypes.c_void_p(_RT_VERSION),
            ctypes.c_void_p(1),
            _LANG_EN_US,
            vbuf,
            len(ver_bytes),
        ):
            ok = False
    except Exception:
        ok = False
    finally:
        committed = bool(k32.EndUpdateResourceW(handle, 0 if ok else 1))

    return ok and committed


def _parse_pyvenv_home(venv_dir: Path) -> Path | None:
    cfg = venv_dir / "pyvenv.cfg"
    if not cfg.exists():
        return None
    try:
        for line in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k.strip().lower() == "home":
                    p = Path(v.strip())
                    if p.exists():
                        return p
    except Exception:
        pass
    return None


def _safe_exe_slug(plugin_id: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", (plugin_id or "roshi-mcp").strip()).strip("-")
    return slug or "roshi-mcp"


def ensure_branded_launcher(
    *,
    plugin_id: str,
    display_name: str,
    venv_dir: Path,
    logo_png_path: Path | None = None,
    version: str = "0.1.0",
) -> tuple[Path, dict[str, str]]:
    """Ensure a branded per-MCP Python launcher exists inside `venv_dir` and return (exe_path, extra_env).

    - Windows: creates `<venv>/Scripts/<plugin_id>.exe` copied from the real base `python.exe`
      (single-process execution, zero 0.6 MB `venvlauncher.exe` shim!) and stamps Win32
      `FileDescription` + custom `RT_ICON` from `logo_png_path`.
    - POSIX (Linux/macOS): creates `<venv>/bin/<plugin_id>` symlink to `python` so `htop`/`ps`
      display `<plugin_id>` instead of `python3`.
    """
    slug = _safe_exe_slug(plugin_id)
    if sys.platform != "win32":
        bin_dir = venv_dir / "bin"
        py = bin_dir / "python"
        if not py.exists():
            py = Path(sys.executable)
        branded = bin_dir / slug
        if bin_dir.exists() and py.exists():
            try:
                if branded.is_symlink() or branded.exists():
                    if branded.resolve() != py.resolve():
                        branded.unlink()
                        branded.symlink_to(py)
                else:
                    branded.symlink_to(py)
                return (branded, {})
            except OSError:
                return (py, {})
        return (py, {})

    # Windows
    scripts_dir = venv_dir / "Scripts"
    fallback_py = scripts_dir / "python.exe"
    home_dir = _parse_pyvenv_home(venv_dir)
    base_py = (home_dir / "python.exe") if home_dir else Path(sys.executable)
    if not base_py.exists():
        base_py = Path(sys.executable)
        home_dir = base_py.parent

    extra_env: dict[str, str] = {}
    if home_dir and home_dir.exists():
        extra_env["ROSHI_PYTHON_HOME"] = str(home_dir)
        cur_path = os.environ.get("PATH", "")
        if str(home_dir).lower() not in cur_path.lower():
            extra_env["PATH"] = str(home_dir) + os.pathsep + cur_path

    if not scripts_dir.exists():
        return (fallback_py if fallback_py.exists() else base_py, extra_env)

    target_exe = scripts_dir / f"{slug}.exe"
    marker_path = scripts_dir / f".brand_{slug}.json"
    sig = {
        "plugin_id": plugin_id,
        "display_name": display_name,
        "version": version,
        "base_py": str(base_py),
        "base_size": base_py.stat().st_size if base_py.exists() else 0,
        "logo": str(logo_png_path) if (logo_png_path and logo_png_path.exists()) else "",
        "logo_mtime": int(logo_png_path.stat().st_mtime) if (logo_png_path and logo_png_path.exists()) else 0,
    }

    # Fast O(1) cache hit when launcher is already stamped and up-to-date
    if target_exe.exists() and marker_path.exists():
        try:
            old = json.loads(marker_path.read_text(encoding="utf-8"))
            if old == sig:
                return (target_exe, extra_env)
        except Exception:
            pass

    tmp_exe = scripts_dir / f".{slug}.tmp.exe"
    try:
        shutil.copy2(base_py, tmp_exe)
        stamped = stamp_windows_exe_identity(
            tmp_exe,
            display_name=display_name,
            icon_png_path=logo_png_path,
            version=version,
            internal_name=slug,
            original_filename=target_exe.name,
        )
        if stamped:
            try:
                tmp_exe.replace(target_exe)
                marker_path.write_text(json.dumps(sig, indent=2) + "\n", encoding="utf-8")
                return (target_exe, extra_env)
            except PermissionError:
                # Target EXE is currently running — keep existing stamped EXE cleanly
                tmp_exe.unlink(missing_ok=True)
                if target_exe.exists():
                    return (target_exe, extra_env)
    except Exception:
        try:
            tmp_exe.unlink(missing_ok=True)
        except OSError:
            pass

    if target_exe.exists():
        return (target_exe, extra_env)
    return (fallback_py if fallback_py.exists() else base_py, extra_env)


def compact_launcher_env(plugin_dir: Path, venv_dir: Path) -> dict[str, str]:
    """Return compact env vars (PYTHONPATH + ROSHI_PYTHON_HOME) safe to store in Server Manager."""
    out: dict[str, str] = {"PYTHONPATH": str(plugin_dir)}
    if sys.platform == "win32":
        home_dir = _parse_pyvenv_home(venv_dir)
        if not home_dir:
            home_dir = Path(sys.executable).parent
        if home_dir.exists():
            out["ROSHI_PYTHON_HOME"] = str(home_dir)
    return out


def apply_current_process_identity(plugin_id: str, display_name: str) -> dict[str, Any]:
    """Set runtime process title / AppUserModelID for the current Python process (Windows, Linux, macOS)."""
    applied: dict[str, Any] = {"plugin_id": plugin_id, "display_name": display_name, "os": sys.platform}
    if sys.platform == "win32":
        try:
            ctypes.windll.kernel32.SetConsoleTitleW(display_name)
            applied["console_title"] = True
        except Exception:
            pass
        try:
            app_id = f"Roshi.{_safe_exe_slug(plugin_id)}"
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
            applied["app_user_model_id"] = app_id
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL("libc.so.6")
            short = _safe_exe_slug(plugin_id).encode("utf-8")[:15] + b"\x00"
            libc.prctl(15, ctypes.c_char_p(short), 0, 0, 0)  # PR_SET_NAME = 15
            applied["prctl_name"] = short.decode("utf-8", errors="ignore").rstrip("\x00")
        except Exception:
            pass
    try:
        import setproctitle  # type: ignore[import-not-found]

        setproctitle.setproctitle(f"{display_name} ({plugin_id})")
        applied["setproctitle"] = True
    except Exception:
        pass
    return applied


def brand_installed_roshi_plugins(
    *,
    plugins_dir: Path | None = None,
    cache_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Stamp branded per-MCP launchers (custom Task Manager icon + name / POSIX symlink) for all installed Roshi MCPs."""
    pdir = (plugins_dir or (Path.home() / ".gemini" / "config" / "plugins")).resolve()
    croot = (cache_root or (Path.home() / ".cache")).resolve()
    results: list[dict[str, Any]] = []
    if not pdir.exists():
        return results

    for child in sorted(pdir.iterdir()):
        if not child.is_dir() or not child.name.startswith("roshi-"):
            continue
        pid = child.name
        venv_dir = croot / pid / "venv"
        if not venv_dir.exists():
            results.append({"plugin_id": pid, "status": "no_venv", "venv_dir": str(venv_dir)})
            continue
        display_name = pid.replace("-", " ").title()
        version = "0.1.0"
        pjson = child / "plugin.json"
        if pjson.exists():
            try:
                manifest = json.loads(pjson.read_text(encoding="utf-8"))
                display_name = str(manifest.get("displayName") or display_name)
                version = str(manifest.get("version") or version)
            except Exception:
                pass
        logo_png = child / "assets" / "logo.png"
        if not logo_png.exists():
            logo_png = None
        exe, extra_env = ensure_branded_launcher(
            plugin_id=pid,
            display_name=display_name,
            venv_dir=venv_dir,
            logo_png_path=logo_png,
            version=version,
        )
        results.append(
            {
                "plugin_id": pid,
                "display_name": display_name,
                "version": version,
                "status": "ok",
                "launcher": str(exe),
                "has_custom_icon": bool(logo_png and logo_png.exists()),
                "extra_env_keys": sorted(extra_env.keys()),
            }
        )
    return results
