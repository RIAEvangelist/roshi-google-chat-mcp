"""Native Chromeless Desktop App Dashboard, Installed PWA Preference & Local App Installer.

Implements Rule 12 for Roshi's Google Chat MCP with zero third-party dependencies:
  - Detects interactive vs isolated Windows desktops (`exebox-*`) and delegates via loopback
    `POST /api/v1/app/open` when invoked from an isolated desktop session.
  - Discovers existing installed local PWAs / desktop app shortcuts across Windows Start Menu
    (`Chrome Apps`, `Edge Apps`, `Roshi Apps`, `Programs`) & Desktop, macOS `~/Applications`,
    and Linux `~/.local/share/applications`, plus `~/.roshi-google-chat-mcp/app_install.json`.
  - Installs OS-native local desktop app shortcuts (`.lnk` + `.ico` from `assets/logo.png` on
    Windows, `.app` bundle on macOS, `.desktop` launcher on Linux) and persists `app_install.json`
    (`0600` on POSIX).
  - Prefers launching the installed local PWA / desktop app directly on `open_dashboard_window()`,
    falling back to chromeless Edge/Chrome/Brave `--app=<url>` (`1120x840` centered, briefly
    promoted then released with `HWND_NOTOPMOST` so it acts like a normal desktop window).
  - Serves W3C Web App Manifest (`/manifest.webmanifest`), Service Worker (`/sw.js`), and the
    Roshi-themed "Install Roshi's Google Chat as a Local Desktop App" popup modal widget.
"""

from __future__ import annotations

import datetime as dt
import html
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

APP_NAME = "Roshi's Google Chat"
APP_SHORT_NAME = "Roshi Chat"
SERVICE_NAME = "Roshi's Google Chat MCP"
SERVICE_ID = "roshi-google-chat-mcp"
APP_DESCRIPTION = (
    "Read, search, thread, vault, watch, redact, and send across Google Chat with SHA-256 FTS5 archive."
)
CANONICAL_HOSTNAME = "roshi.chat.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}/"
DEFAULT_PORT = 8788
STATE_DIR_ENV = "ROSHI_GCHAT_STATE_DIR"
DEFAULT_STATE_DIR_NAME = ".roshi-google-chat-mcp"
DEFAULT_LOGO_PATH = Path(__file__).resolve().parent.parent / "assets" / "logo.png"

APP_INSTALL_FILENAME = "app_install.json"
DEFAULT_WINDOW_WIDTH = 1120
DEFAULT_WINDOW_HEIGHT = 840


SERVICE_WORKER_JS = """/* Roshi Local Desktop App Service Worker (network-first for live Sanctuary state) */
const CACHE_NAME = "roshi-chat-shell-v1";
const SHELL_ASSETS = ["/assets/logo.png", "/assets/mokugyo.png", "/assets/mokugyo-mallet.png"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS).catch(() => {})).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  const url = new URL(event.request.url);
  if (url.pathname.startsWith("/api/")) return;
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request))
  );
});
"""


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def resolve_state_dir(state_dir: Path | str | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir).expanduser()
    env_dir = (os.environ.get(STATE_DIR_ENV) or "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / DEFAULT_STATE_DIR_NAME


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")
    return slug or "roshi-app"


def _normalize_match_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (value or "").lower())


def get_desktop_session_info() -> dict[str, Any]:
    """Detect whether the current process runs on the interactive user desktop or an isolated one."""
    info: dict[str, Any] = {
        "os": sys.platform,
        "desktop_name": "Default",
        "is_interactive_default": True,
        "warning": "",
    }
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            hdesk = user32.GetThreadDesktop(kernel32.GetCurrentThreadId())
            buf = ctypes.create_unicode_buffer(256)
            needed = wintypes.DWORD()
            if user32.GetUserObjectInformationW(hdesk, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
                dname = buf.value or "Default"
                info["desktop_name"] = dname
                if dname.lower() != "default":
                    info["is_interactive_default"] = False
                    info["warning"] = (
                        f"Process is running inside an isolated Windows desktop ('{dname}'), "
                        "so GUI windows spawned directly here cannot appear on your main Default desktop."
                    )
        except Exception:
            pass
    elif sys.platform.startswith("linux") and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        info["desktop_name"] = "headless"
        info["is_interactive_default"] = False
        info["warning"] = "No DISPLAY or WAYLAND_DISPLAY detected (headless Linux session)."
    return info


def find_app_mode_browser(
    browser: str | None = None,
    *,
    state_dir: Path | str | None = None,
) -> tuple[str | None, str]:
    """Locate Chrome, Brave, Edge, or Chromium supporting chromeless `--app=<url>` windows.

    Honors an explicit `browser` argument or the user's saved `preferred_browser` from
    `auth_preferences.json`, and prefers Google Chrome ahead of Edge by default.
    """
    try:
        from .auth import resolve_browser_choice

        chosen = resolve_browser_choice(browser, state_dir=state_dir, require_chromium=True)
        exe = chosen.get("executable_path")
        if exe and Path(exe).is_file():
            return (str(exe), str(chosen.get("name") or Path(exe).stem))
    except Exception:
        pass

    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        candidates = [
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google Chrome"),
            (r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe", "Google Chrome"),
            (str(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe"), "Google Chrome"),
            (r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", "Brave"),
            (str(Path(local_app) / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe"), "Brave"),
            (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge"),
            (r"C:\Program Files\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge"),
            (str(Path(local_app) / "Microsoft" / "Edge" / "Application" / "msedge.exe"), "Microsoft Edge"),
        ]
        for exe, label in candidates:
            if Path(exe).is_file():
                return (exe, label)
        for bin_name, label in (
            ("chrome", "Google Chrome"),
            ("brave", "Brave"),
            ("msedge", "Microsoft Edge"),
        ):
            found = shutil.which(bin_name)
            if found:
                return (found, label)
    elif sys.platform == "darwin":
        candidates = [
            ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "Google Chrome"),
            ("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser", "Brave"),
            ("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "Microsoft Edge"),
            ("/Applications/Chromium.app/Contents/MacOS/Chromium", "Chromium"),
        ]
        for exe, label in candidates:
            if Path(exe).is_file():
                return (exe, label)
    else:
        for bin_name, label in (
            ("google-chrome", "Google Chrome"),
            ("google-chrome-stable", "Google Chrome"),
            ("brave-browser", "Brave"),
            ("microsoft-edge", "Microsoft Edge"),
            ("microsoft-edge-stable", "Microsoft Edge"),
            ("chromium", "Chromium"),
            ("chromium-browser", "Chromium"),
        ):
            found = shutil.which(bin_name)
            if found:
                return (found, label)
    return (None, "")


def load_app_install_state(state_dir: Path | str | None = None) -> dict[str, Any]:
    sdir = resolve_state_dir(state_dir)
    path = sdir / APP_INSTALL_FILENAME
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except (OSError, json.JSONDecodeError):
            pass
    return {}


def save_app_install_state(data: dict[str, Any], state_dir: Path | str | None = None) -> Path:
    sdir = resolve_state_dir(state_dir)
    path = sdir / APP_INSTALL_FILENAME
    _atomic_write_json(path, data)
    return path


def dismiss_app_install_prompt(
    state_dir: Path | str | None = None,
    *,
    dismissed: bool = True,
) -> dict[str, Any]:
    sdir = resolve_state_dir(state_dir)
    cur = load_app_install_state(sdir)
    cur["dismissed"] = bool(dismissed)
    cur["dismissed_at"] = _now_iso() if dismissed else None
    cur["updated_at"] = _now_iso()
    save_app_install_state(cur, sdir)
    return find_installed_pwa_or_app(state_dir=sdir)


def _candidate_match_keys(app_name: str, short_name: str, canonical_hostname: str) -> set[str]:
    raw = [
        app_name,
        short_name,
        f"{app_name} MCP",
        canonical_hostname,
        canonical_hostname.replace(".local", ""),
    ]
    return {_normalize_match_key(v) for v in raw if v and _normalize_match_key(v)}


def _name_matches(candidate: str, keys: set[str]) -> bool:
    norm = _normalize_match_key(candidate)
    if not norm:
        return False
    for k in keys:
        if norm == k or (len(k) >= 6 and k in norm):
            return True
    return False


def _scan_windows_shortcuts(keys: set[str]) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    seen: set[str] = set()
    appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    programs = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs"
    search_dirs: list[tuple[str, Path]] = [
        ("pwa_shortcut", programs / "Chrome Apps"),
        ("pwa_shortcut", programs / "Edge Apps"),
        ("roshi_desktop_app", programs / "Roshi Apps"),
        ("pwa_shortcut", programs),
        ("desktop_shortcut", Path.home() / "Desktop"),
        ("desktop_shortcut", Path.home() / "OneDrive" / "Desktop"),
    ]
    for source, directory in search_dirs:
        if not directory.is_dir():
            continue
        try:
            for item in directory.iterdir():
                if item.is_file() and item.suffix.lower() == ".lnk":
                    if _name_matches(item.stem, keys):
                        resolved = str(item)
                        if resolved not in seen:
                            seen.add(resolved)
                            found.append((source, item))
        except OSError:
            continue
    return found


def _scan_macos_apps(keys: set[str]) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    seen: set[str] = set()
    apps_dir = Path.home() / "Applications"
    search_dirs: list[tuple[str, Path]] = [
        ("pwa_shortcut", apps_dir / "Chrome Apps.localized"),
        ("pwa_shortcut", apps_dir / "Edge Apps.localized"),
        ("roshi_desktop_app", apps_dir / "Roshi Apps"),
        ("macos_app", apps_dir),
    ]
    for source, directory in search_dirs:
        if not directory.is_dir():
            continue
        try:
            for item in directory.iterdir():
                if item.suffix.lower() == ".app" and _name_matches(item.stem, keys):
                    resolved = str(item)
                    if resolved not in seen:
                        seen.add(resolved)
                        found.append((source, item))
        except OSError:
            continue
    return found


def _scan_linux_desktop_entries(keys: set[str], canonical_hostname: str) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    seen: set[str] = set()
    search_dirs: list[tuple[str, Path]] = [
        ("linux_desktop", Path.home() / ".local" / "share" / "applications"),
        ("desktop_shortcut", Path.home() / "Desktop"),
    ]
    host_lower = (canonical_hostname or "").lower()
    for source, directory in search_dirs:
        if not directory.is_dir():
            continue
        try:
            for item in directory.iterdir():
                if not item.is_file() or item.suffix.lower() != ".desktop":
                    continue
                matched = _name_matches(item.stem, keys)
                if not matched:
                    try:
                        txt = item.read_text(encoding="utf-8", errors="ignore")
                        if host_lower and host_lower in txt.lower():
                            matched = True
                        else:
                            for line in txt.splitlines():
                                if line.startswith("Name=") and _name_matches(line[5:].strip(), keys):
                                    matched = True
                                    break
                    except OSError:
                        pass
                if matched:
                    resolved = str(item)
                    if resolved not in seen:
                        seen.add(resolved)
                        found.append((source, item))
        except OSError:
            continue
    return found


def find_installed_pwa_or_app(
    app_name: str = APP_NAME,
    short_name: str = APP_SHORT_NAME,
    canonical_hostname: str = CANONICAL_HOSTNAME,
    state_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Detect whether the local PWA or Roshi Desktop App is installed on this OS."""
    sdir = resolve_state_dir(state_dir)
    state_path = sdir / APP_INSTALL_FILENAME
    saved = load_app_install_state(sdir)
    keys = _candidate_match_keys(app_name, short_name, canonical_hostname)

    shortcut_paths: list[str] = []
    launch_path: str | None = None
    source: str | None = None

    # 1. Scan OS-native PWA & desktop app locations first (so browser-installed PWAs take top priority)
    discovered: list[tuple[str, Path]] = []
    if sys.platform == "win32":
        discovered = _scan_windows_shortcuts(keys)
    elif sys.platform == "darwin":
        discovered = _scan_macos_apps(keys)
    else:
        discovered = _scan_linux_desktop_entries(keys, canonical_hostname)

    for src, path in discovered:
        s = str(path)
        if s not in shortcut_paths:
            shortcut_paths.append(s)
        if launch_path is None:
            launch_path = s
            source = src

    # 2. Check persisted app_install.json recorded shortcuts/launch_path
    saved_launch = str(saved.get("launch_path") or "").strip()
    if saved_launch and Path(saved_launch).exists():
        if saved_launch not in shortcut_paths:
            shortcut_paths.append(saved_launch)
        if launch_path is None:
            launch_path = saved_launch
            source = str(saved.get("source") or "roshi_desktop_app")

    for raw_p in saved.get("shortcut_paths") or []:
        sp = str(raw_p or "").strip()
        if sp and Path(sp).exists():
            if sp not in shortcut_paths:
                shortcut_paths.append(sp)
            if launch_path is None:
                launch_path = sp
                source = str(saved.get("source") or "roshi_desktop_app")

    installed = bool(launch_path)
    browser_exe, browser_name = find_app_mode_browser(state_dir=sdir)

    return {
        "installed": installed,
        "source": source,
        "launch_path": launch_path,
        "shortcut_paths": shortcut_paths,
        "dismissed": bool(saved.get("dismissed", False)),
        "dismissed_at": saved.get("dismissed_at"),
        "installed_at": saved.get("installed_at"),
        "app_name": app_name,
        "short_name": short_name,
        "canonical_hostname": canonical_hostname,
        "canonical_url": f"https://{canonical_hostname}/",
        "state_path": str(state_path),
        "browser_available": bool(browser_exe),
        "browser_name": browser_name,
    }


def png_to_ico(logo_path: Path | str, ico_path: Path | str) -> Path:
    """Convert a PNG image into a valid Windows `.ico` file using Python stdlib (PNG-in-ICO)."""
    src = Path(logo_path)
    dst = Path(ico_path)
    if not src.is_file():
        raise FileNotFoundError(f"Logo PNG not found: {src}")

    png_bytes = src.read_bytes()
    if len(png_bytes) < 24 or png_bytes[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"Invalid PNG image: {src}")

    width, height = struct.unpack(">II", png_bytes[16:24])

    # Optional Pillow downscale if >256px for maximum legacy Windows Shell compatibility
    if width > 256 or height > 256:
        try:
            from PIL import Image  # type: ignore[import-not-found]

            with Image.open(io.BytesIO(png_bytes)) as img:
                rgba = img.convert("RGBA")
                resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS", 1)
                rgba.thumbnail((256, 256), resample)
                out = io.BytesIO()
                rgba.save(out, format="PNG")
                png_bytes = out.getvalue()
                width, height = rgba.size
        except Exception:
            pass

    b_width = width if 0 < width < 256 else 0
    b_height = height if 0 < height < 256 else 0

    icondir = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack(
        "<BBBBHHII",
        b_width,
        b_height,
        0,
        0,
        1,
        32,
        len(png_bytes),
        22,
    )
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f"{dst.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_bytes(icondir + entry + png_bytes)
    os.replace(tmp, dst)
    return dst


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _create_windows_lnk(
    shortcut_path: Path,
    *,
    target_path: str,
    arguments: str,
    icon_path: Path | None,
    description: str,
) -> Path:
    shortcut_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "$ws = New-Object -ComObject WScript.Shell",
        f"$sc = $ws.CreateShortcut({_ps_quote(str(shortcut_path))})",
        f"$sc.TargetPath = {_ps_quote(target_path)}",
        f"$sc.Arguments = {_ps_quote(arguments)}",
        f"$sc.Description = {_ps_quote(description)}",
    ]
    if icon_path and icon_path.is_file():
        lines.append(f"$sc.IconLocation = {_ps_quote(f'{icon_path},0')}")
    lines.append("$sc.Save()")
    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        "; ".join(lines),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20.0)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed creating Windows shortcut: {(proc.stderr or proc.stdout).strip()}")
    return shortcut_path


def _create_macos_app_bundle(
    app_bundle_path: Path,
    *,
    app_name: str,
    launch_url: str,
    browser_exe: str | None,
    profile_dir: Path,
    logo_path: Path | None,
) -> Path:
    contents = app_bundle_path / "Contents"
    macos_dir = contents / "MacOS"
    resources = contents / "Resources"
    macos_dir.mkdir(parents=True, exist_ok=True)
    resources.mkdir(parents=True, exist_ok=True)

    bundle_id = f"local.roshi.{_slugify(app_name)}"
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>launch</string>
  <key>CFBundleIdentifier</key><string>{html.escape(bundle_id)}</string>
  <key>CFBundleName</key><string>{html.escape(app_name)}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1.0</string>
</dict>
</plist>
"""
    (contents / "Info.plist").write_text(plist, encoding="utf-8")
    if logo_path and logo_path.is_file():
        shutil.copy2(logo_path, resources / "logo.png")

    if browser_exe:
        script = (
            "#!/bin/sh\n"
            f'exec "{browser_exe}" --app="{launch_url}" --user-data-dir="{profile_dir}" '
            f"--window-size={DEFAULT_WINDOW_WIDTH},{DEFAULT_WINDOW_HEIGHT} --new-window --no-first-run\n"
        )
    else:
        script = f'#!/bin/sh\nexec open "{launch_url}"\n'

    launcher = macos_dir / "launch"
    launcher.write_text(script, encoding="utf-8")
    try:
        os.chmod(launcher, 0o755)
    except OSError:
        pass
    return app_bundle_path


def _create_linux_desktop_file(
    desktop_path: Path,
    *,
    app_name: str,
    launch_url: str,
    browser_exe: str | None,
    profile_dir: Path,
    logo_path: Path | None,
) -> Path:
    desktop_path.parent.mkdir(parents=True, exist_ok=True)
    if browser_exe:
        exec_cmd = (
            f'"{browser_exe}" --app="{launch_url}" --user-data-dir="{profile_dir}" '
            f"--window-size={DEFAULT_WINDOW_WIDTH},{DEFAULT_WINDOW_HEIGHT} --new-window --no-first-run"
        )
    else:
        exec_cmd = f'xdg-open "{launch_url}"'
    icon_line = f"Icon={logo_path}\n" if logo_path and logo_path.is_file() else ""
    content = (
        "[Desktop Entry]\n"
        "Version=1.0\n"
        "Type=Application\n"
        f"Name={app_name}\n"
        f"Comment={app_name} — Local Sanctuary Dashboard\n"
        f"Exec={exec_cmd}\n"
        f"{icon_line}"
        "Terminal=false\n"
        "Categories=Network;Utility;\n"
        f"StartupWMClass={_slugify(app_name)}\n"
    )
    desktop_path.write_text(content, encoding="utf-8")
    try:
        os.chmod(desktop_path, 0o755)
    except OSError:
        pass
    return desktop_path


def install_local_desktop_app(
    app_name: str = APP_NAME,
    short_name: str = APP_SHORT_NAME,
    canonical_hostname: str = CANONICAL_HOSTNAME,
    port: int = DEFAULT_PORT,
    logo_path: Path | str | None = None,
    state_dir: Path | str | None = None,
    create_desktop_shortcut: bool = True,
    browser: str | None = None,
) -> dict[str, Any]:
    """Install OS-native Start Menu / Desktop app shortcuts and persist `app_install.json` (0600)."""
    sdir = resolve_state_dir(state_dir)
    sdir.mkdir(parents=True, exist_ok=True)
    canonical_url = f"https://{canonical_hostname}/"
    logo = Path(logo_path) if logo_path is not None else DEFAULT_LOGO_PATH
    profile_dir = sdir / "desktop_app_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)

    browser_exe, browser_name = find_app_mode_browser(browser=browser, state_dir=sdir)
    icon_path: Path | None = None
    if logo.is_file():
        try:
            icon_path = png_to_ico(logo, sdir / "app_icon.ico")
        except Exception:
            icon_path = None

    shortcut_paths: list[str] = []
    source = "roshi_desktop_app"

    if sys.platform == "win32":
        if not browser_exe:
            return {
                "status": "error",
                "installed": False,
                "error": "No Edge, Chrome, or Brave browser found for chromeless desktop app installation.",
                "canonical_url": canonical_url,
            }
        args = (
            f'--app="{canonical_url}" '
            f'--user-data-dir="{profile_dir}" '
            f"--window-size={DEFAULT_WINDOW_WIDTH},{DEFAULT_WINDOW_HEIGHT} "
            "--new-window --no-first-run --no-default-browser-check"
        )
        appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
        start_menu_lnk = (
            appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Roshi Apps" / f"{app_name}.lnk"
        )
        _create_windows_lnk(
            start_menu_lnk,
            target_path=browser_exe,
            arguments=args,
            icon_path=icon_path,
            description=f"{app_name} — Local Sanctuary Dashboard",
        )
        shortcut_paths.append(str(start_menu_lnk))

        if create_desktop_shortcut:
            desktop_dir = Path.home() / "Desktop"
            if desktop_dir.is_dir():
                desktop_lnk = desktop_dir / f"{app_name}.lnk"
                _create_windows_lnk(
                    desktop_lnk,
                    target_path=browser_exe,
                    arguments=args,
                    icon_path=icon_path,
                    description=f"{app_name} — Local Sanctuary Dashboard",
                )
                shortcut_paths.append(str(desktop_lnk))

    elif sys.platform == "darwin":
        source = "macos_app"
        app_bundle = Path.home() / "Applications" / f"{app_name}.app"
        _create_macos_app_bundle(
            app_bundle,
            app_name=app_name,
            launch_url=canonical_url,
            browser_exe=browser_exe,
            profile_dir=profile_dir,
            logo_path=logo if logo.is_file() else None,
        )
        shortcut_paths.append(str(app_bundle))

    else:
        source = "linux_desktop"
        slug = _slugify(app_name)
        apps_entry = Path.home() / ".local" / "share" / "applications" / f"{slug}.desktop"
        _create_linux_desktop_file(
            apps_entry,
            app_name=app_name,
            launch_url=canonical_url,
            browser_exe=browser_exe,
            profile_dir=profile_dir,
            logo_path=logo if logo.is_file() else None,
        )
        shortcut_paths.append(str(apps_entry))
        if create_desktop_shortcut:
            desktop_dir = Path.home() / "Desktop"
            if desktop_dir.is_dir():
                desk_entry = desktop_dir / f"{slug}.desktop"
                _create_linux_desktop_file(
                    desk_entry,
                    app_name=app_name,
                    launch_url=canonical_url,
                    browser_exe=browser_exe,
                    profile_dir=profile_dir,
                    logo_path=logo if logo.is_file() else None,
                )
                shortcut_paths.append(str(desk_entry))

    launch_path = shortcut_paths[0] if shortcut_paths else None
    now = _now_iso()
    record: dict[str, Any] = {
        "installed": True,
        "source": source,
        "app_name": app_name,
        "short_name": short_name,
        "canonical_hostname": canonical_hostname,
        "canonical_url": canonical_url,
        "port": int(port),
        "browser": browser_name,
        "browser_exe": browser_exe,
        "icon_path": str(icon_path) if icon_path else None,
        "launch_path": launch_path,
        "shortcut_paths": shortcut_paths,
        "profile_dir": str(profile_dir),
        "installed_at": now,
        "updated_at": now,
        "dismissed": False,
        "dismissed_at": None,
    }
    state_path = save_app_install_state(record, sdir)

    return {
        "status": "installed",
        "installed": True,
        "source": source,
        "app_name": app_name,
        "short_name": short_name,
        "canonical_url": canonical_url,
        "browser": browser_name,
        "icon_path": str(icon_path) if icon_path else None,
        "launch_path": launch_path,
        "shortcut_paths": shortcut_paths,
        "state_path": str(state_path),
        "installed_at": now,
    }


def _hostname_resolves(hostname: str) -> bool:
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except OSError:
        return False


def _probe_loopback_health(port: int, timeout: float = 0.4) -> bool:
    if not port or port <= 0:
        return False
    url = f"http://127.0.0.1:{int(port)}/api/v1/health"
    req = urllib.request.Request(url, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def _delegate_open_via_loopback(
    port: int,
    *,
    prefer_installed: bool = True,
    start_path: str = "/",
    browser: str | None = None,
    timeout: float = 3.0,
) -> dict[str, Any] | None:
    """Delegate desktop window opening to a running hosting daemon on the user's Default desktop."""
    url = f"http://127.0.0.1:{int(port)}/api/v1/app/open"
    payload_dict: dict[str, Any] = {
        "delegated": True,
        "prefer_installed": bool(prefer_installed),
        "start_path": start_path,
    }
    if browser:
        payload_dict["browser"] = browser
    payload = json.dumps(payload_dict).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
            if isinstance(body, dict):
                body["delegated_via_loopback"] = True
                return body
    except Exception:
        return None
    return None


def _win32_promote_dashboard_window(title_markers: tuple[str, ...]) -> None:
    """Center the dashboard window (1120x840), briefly promote to foreground, then release HWND_NOTOPMOST."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        upper_markers = [m.upper() for m in title_markers if m]

        for _ in range(32):
            time.sleep(0.25)
            found: list[int] = []

            def _cb(hwnd: int, _lparam: int) -> bool:
                if not user32.IsWindowVisible(hwnd):
                    return True
                n = user32.GetWindowTextLengthW(hwnd)
                if n <= 0:
                    return True
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                upper = buf.value.upper()
                if any(m in upper for m in upper_markers):
                    found.append(hwnd)
                return True

            user32.EnumWindows(EnumWindowsProc(_cb), 0)
            if found:
                hwnd = found[0]
                sw = user32.GetSystemMetrics(0)
                sh = user32.GetSystemMetrics(1)
                w = min(DEFAULT_WINDOW_WIDTH, max(760, sw - 80))
                h = min(DEFAULT_WINDOW_HEIGHT, max(680, sh - 80))
                x = max(20, (sw - w) // 2)
                y = max(20, (sh - h) // 2)
                fg = user32.GetForegroundWindow()
                fg_tid = user32.GetWindowThreadProcessId(fg, None) if fg else 0
                cur_tid = ctypes.windll.kernel32.GetCurrentThreadId()
                attached = False
                if fg_tid and fg_tid != cur_tid:
                    attached = bool(user32.AttachThreadInput(fg_tid, cur_tid, True))
                try:
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                    user32.SetWindowPos(hwnd, -1, x, y, w, h, 0x0040)  # HWND_TOPMOST | SWP_SHOWWINDOW
                    user32.SetWindowPos(
                        hwnd, -2, 0, 0, 0, 0, 0x0043
                    )  # HWND_NOTOPMOST | SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW
                    user32.BringWindowToTop(hwnd)
                    user32.SetForegroundWindow(hwnd)
                finally:
                    if attached:
                        user32.AttachThreadInput(fg_tid, cur_tid, False)
                return
    except Exception:
        pass


def _promote_dashboard_window(proc_pid: int | None, title_markers: tuple[str, ...]) -> None:
    if sys.platform == "win32":
        _win32_promote_dashboard_window(title_markers)
        return
    if sys.platform == "darwin" and proc_pid and shutil.which("osascript"):
        for _ in range(12):
            time.sleep(0.3)
            try:
                res = subprocess.run(
                    [
                        "osascript",
                        "-e",
                        f'tell application "System Events" to set frontmost of first process whose unix id is {int(proc_pid)} to true',
                    ],
                    capture_output=True,
                    timeout=2.0,
                )
                if res.returncode == 0:
                    return
            except Exception:
                return
    elif sys.platform.startswith("linux"):
        wmctrl = shutil.which("wmctrl")
        xdotool = shutil.which("xdotool")
        marker = title_markers[0] if title_markers else APP_NAME
        for _ in range(15):
            time.sleep(0.3)
            try:
                if wmctrl:
                    r = subprocess.run([wmctrl, "-a", marker], capture_output=True, timeout=2.0)
                    if r.returncode == 0:
                        return
                elif xdotool:
                    r = subprocess.run(
                        [xdotool, "search", "--name", marker, "windowactivate"],
                        capture_output=True,
                        timeout=2.0,
                    )
                    if r.returncode == 0:
                        return
            except Exception:
                return


def _launch_installed_shortcut(launch_path: str) -> tuple[bool, int | None, str]:
    """Launch an installed OS shortcut / PWA directly."""
    p = Path(launch_path)
    if not p.exists():
        return (False, None, f"Installed app path does not exist: {launch_path}")
    try:
        if sys.platform == "win32":
            if hasattr(os, "startfile"):
                os.startfile(str(p))  # type: ignore[attr-defined]
                return (True, None, "os.startfile")
            proc = subprocess.Popen(
                ["cmd", "/c", "start", "", str(p)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
            return (True, proc.pid, "cmd-start")
        if sys.platform == "darwin":
            proc = subprocess.Popen(
                ["open", "-a", str(p)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
            return (True, proc.pid, "macos-open")
        # Linux .desktop file
        if p.suffix.lower() == ".desktop":
            gtk_launch = shutil.which("gtk-launch")
            if gtk_launch:
                proc = subprocess.Popen(
                    [gtk_launch, p.stem],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                )
                return (True, proc.pid, "gtk-launch")
            gio = shutil.which("gio")
            if gio:
                proc = subprocess.Popen(
                    [gio, "launch", str(p)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                )
                return (True, proc.pid, "gio-launch")
        proc = subprocess.Popen(
            [str(p)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        return (True, proc.pid, "direct-exec")
    except Exception as exc:
        return (False, None, str(exc))


def open_dashboard_window(
    *,
    app_name: str = APP_NAME,
    short_name: str = APP_SHORT_NAME,
    canonical_hostname: str = CANONICAL_HOSTNAME,
    port: int | None = None,
    state_dir: Path | str | None = None,
    start_path: str = "/",
    prefer_installed: bool = True,
    prefer_https: bool = True,
    wait_for_promote: bool = False,
    delegated: bool = False,
    hosting_manager: Any = None,
    browser: str | None = None,
) -> dict[str, Any]:
    """Ensure the Sanctuary Dashboard server is running and open it as a native desktop app window.

    Behavior:
      1. Starts the built-in Sanctuary Status & Hosting Dashboard server if not already running.
      2. If called from an isolated Windows desktop (`exebox-*`), delegates via loopback
         `POST /api/v1/app/open` to a running daemon on the interactive desktop.
      3. Prefers launching an installed local PWA or Roshi Desktop App directly when installed.
      4. Otherwise opens Edge/Chrome/Brave in chromeless `--app=<url>` mode (`1120x840` centered,
         briefly promoted then released with `HWND_NOTOPMOST`).
    """
    from . import hosting

    mgr = hosting_manager if hosting_manager is not None else hosting.get_hosting_manager()
    sdir = resolve_state_dir(state_dir if state_dir is not None else mgr.state_dir)
    cfg = mgr.load_config()
    target_port = int(port) if port is not None else (mgr.bound_port or cfg.port)
    canonical_url = f"https://{canonical_hostname}/"
    clean_path = "/" + (start_path or "/").lstrip("/")

    # 1. Ensure Sanctuary Dashboard HTTP server is running (reuse external daemon if already alive)
    server_running = bool(mgr.is_running)
    active_port = mgr.bound_port or target_port
    if not server_running:
        if _probe_loopback_health(target_port):
            server_running = True
            active_port = target_port
        else:
            if hosting_manager is None:
                st = hosting.start_hosting_server(port=port)
            else:
                st = mgr.start(port=port, sync_server_manager=True)
            server_running = bool(st.get("running", True))
            active_port = int(st.get("port") or mgr.bound_port or target_port)

    # 2. Check desktop session; delegate via loopback if running inside isolated desktop (exebox-*)
    desk = get_desktop_session_info()
    if not desk.get("is_interactive_default", True):
        if not delegated:
            delegated_res = _delegate_open_via_loopback(
                active_port,
                prefer_installed=prefer_installed,
                start_path=clean_path,
                browser=browser,
            )
            if delegated_res and delegated_res.get("launched"):
                return delegated_res
        return {
            "status": "isolated_desktop",
            "launched": False,
            "reason": f"isolated_desktop:{desk.get('desktop_name', 'unknown')}",
            "canonical_url": canonical_url,
            "dashboard_url": canonical_url,
            "server_running": server_running,
            "desktop_session": desk,
            "message": (
                f"Sanctuary Dashboard server is active at {canonical_url}, but this process is on an "
                f"isolated desktop ('{desk.get('desktop_name')}'). Open {canonical_url} on your main desktop."
            ),
        }

    title_markers = (SERVICE_NAME, app_name, short_name, "Sanctuary Hosting Dashboard")
    installed_info = find_installed_pwa_or_app(
        app_name=app_name,
        short_name=short_name,
        canonical_hostname=canonical_hostname,
        state_dir=sdir,
    )

    # 3. Prefer launching the installed local PWA / desktop app directly if installed
    if prefer_installed and installed_info.get("installed") and installed_info.get("launch_path"):
        ok, pid, launcher = _launch_installed_shortcut(str(installed_info["launch_path"]))
        if ok:
            t = threading.Thread(
                target=_promote_dashboard_window,
                args=(pid, title_markers),
                daemon=True,
                name=f"roshi-promote-{SERVICE_ID}",
            )
            t.start()
            if wait_for_promote:
                t.join(timeout=2.5)
            return {
                "status": "opened",
                "launched": True,
                "launch_mode": "installed_pwa_or_app",
                "source": installed_info.get("source"),
                "launcher": launcher,
                "launch_path": installed_info.get("launch_path"),
                "canonical_url": canonical_url,
                "dashboard_url": canonical_url,
                "server_running": server_running,
                "installed_app": installed_info,
            }

    # 4. Fallback: launch Chrome / Brave / Edge in chromeless `--app=<url>` desktop mode
    exe, browser_name = find_app_mode_browser(browser=browser, state_dir=sdir)
    if not exe:
        return {
            "status": "no_browser",
            "launched": False,
            "reason": "no_app_browser_found",
            "canonical_url": canonical_url,
            "dashboard_url": canonical_url,
            "server_running": server_running,
            "installed_app": installed_info,
            "message": (
                f"Sanctuary Dashboard server is running at {canonical_url}, but no Edge/Chrome/Brave "
                "browser was found for chromeless `--app` window launch."
            ),
        }

    if prefer_https and _hostname_resolves(canonical_hostname):
        launch_url = f"https://{canonical_hostname}{clean_path}"
    else:
        launch_url = f"http://127.0.0.1:{int(active_port)}{clean_path}"

    profile_dir = sdir / "desktop_app_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        exe,
        f"--app={launch_url}",
        f"--user-data-dir={profile_dir}",
        f"--window-size={DEFAULT_WINDOW_WIDTH},{DEFAULT_WINDOW_HEIGHT}",
        "--new-window",
        "--no-first-run",
        "--no-default-browser-check",
        "--no-proxy-server",
    ]
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
    }
    kwargs: dict[str, Any] = {
        "env": env,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 1  # SW_SHOWNORMAL
        kwargs["startupinfo"] = si
        kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
        )
    else:
        kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd, **kwargs)
        t = threading.Thread(
            target=_promote_dashboard_window,
            args=(proc.pid, title_markers),
            daemon=True,
            name=f"roshi-promote-{SERVICE_ID}",
        )
        t.start()
        if wait_for_promote:
            t.join(timeout=2.5)
        return {
            "status": "opened",
            "launched": True,
            "launch_mode": "chromeless_app_window",
            "browser": browser_name,
            "pid": proc.pid,
            "canonical_url": canonical_url,
            "dashboard_url": canonical_url,
            "server_running": server_running,
            "installed_app": installed_info,
        }
    except Exception as exc:
        return {
            "status": "error",
            "launched": False,
            "reason": str(exc),
            "canonical_url": canonical_url,
            "dashboard_url": canonical_url,
            "server_running": server_running,
            "installed_app": installed_info,
        }


def build_manifest_json(
    app_name: str = APP_NAME,
    short_name: str = APP_SHORT_NAME,
    canonical_hostname: str = CANONICAL_HOSTNAME,
    description: str = APP_DESCRIPTION,
) -> dict[str, Any]:
    """Build the W3C Web App Manifest (`/manifest.webmanifest`) for PWA installation."""
    return {
        "id": f"https://{canonical_hostname}/",
        "name": app_name,
        "short_name": short_name,
        "description": description,
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "display_override": ["window-controls-overlay", "standalone"],
        "background_color": "#08101c",
        "theme_color": "#08101c",
        "icons": [
            {
                "src": "/assets/logo.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any maskable",
            }
        ],
    }


def render_app_install_widget(
    app_name: str = APP_NAME,
    canonical_url: str = CANONICAL_URL,
) -> str:
    """Render the Roshi-themed local desktop app install modal, floating pill, and PWA script."""
    esc_name = html.escape(app_name)
    esc_url = html.escape(canonical_url)
    return f"""
  <style>
    .roshi-app-pill {{
      position: fixed;
      left: 20px;
      bottom: 20px;
      z-index: 45;
      display: none;
      align-items: center;
      gap: 8px;
      padding: 9px 15px;
      border-radius: 999px;
      background: linear-gradient(135deg, rgba(15, 25, 41, 0.96), rgba(21, 34, 56, 0.96));
      border: 1px solid rgba(212, 168, 83, 0.55);
      color: #f0c975;
      font-weight: 700;
      font-size: 0.84rem;
      cursor: pointer;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.42);
    }}
    .roshi-app-pill:hover {{
      border-color: #38bdf8;
      color: #ffffff;
    }}
    .roshi-app-pill img {{
      width: 18px;
      height: 18px;
      object-fit: contain;
    }}
    .roshi-app-modal-backdrop {{
      position: fixed;
      inset: 0;
      z-index: 60;
      display: none;
      align-items: center;
      justify-content: center;
      padding: 20px;
      background: rgba(4, 9, 18, 0.72);
      backdrop-filter: blur(6px);
    }}
    .roshi-app-modal-backdrop.open {{
      display: flex;
    }}
    .roshi-app-modal {{
      width: 100%;
      max-width: 470px;
      border-radius: 18px;
      background: linear-gradient(155deg, #0f1929 0%, #08101c 100%);
      border: 1px solid rgba(212, 168, 83, 0.45);
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.62);
      padding: 22px 24px 20px;
      color: #e8eef7;
    }}
    .roshi-app-modal-head {{
      display: flex;
      align-items: center;
      gap: 14px;
      margin-bottom: 12px;
    }}
    .roshi-app-modal-head img {{
      width: 48px;
      height: 48px;
      object-fit: contain;
      flex: 0 0 auto;
      filter: drop-shadow(0 0 12px rgba(212, 168, 83, 0.3));
    }}
    .roshi-app-modal-badge {{
      display: inline-block;
      font-size: 0.7rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      padding: 2px 9px;
      border-radius: 999px;
      color: #38bdf8;
      background: rgba(56, 189, 248, 0.14);
      border: 1px solid rgba(56, 189, 248, 0.35);
      margin-bottom: 5px;
    }}
    .roshi-app-modal h3 {{
      margin: 0;
      font-size: 1.08rem;
      color: #f0c975;
      line-height: 1.3;
    }}
    .roshi-app-modal p {{
      margin: 0 0 12px;
      color: #93a4bd;
      font-size: 0.88rem;
      line-height: 1.5;
    }}
    .roshi-app-modal ul {{
      margin: 0 0 16px;
      padding-left: 18px;
      color: #cfe0f5;
      font-size: 0.84rem;
      line-height: 1.55;
    }}
    .roshi-app-modal .roshi-app-url {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      color: #38bdf8;
      font-size: 0.8rem;
    }}
    .roshi-app-modal-actions {{
      display: flex;
      align-items: center;
      justify-content: flex-end;
      gap: 10px;
      flex-wrap: wrap;
    }}
    .roshi-app-btn-install {{
      background: linear-gradient(135deg, #d4a853, #b58932);
      color: #08101c;
      border: 1px solid #f0c975;
      border-radius: 10px;
      padding: 10px 16px;
      font-weight: 700;
      font-size: 0.88rem;
      cursor: pointer;
    }}
    .roshi-app-btn-dismiss {{
      background: #152238;
      color: #cbd5e1;
      border: 1px solid rgba(147, 164, 189, 0.3);
      border-radius: 10px;
      padding: 10px 14px;
      font-weight: 600;
      font-size: 0.86rem;
      cursor: pointer;
    }}
    .roshi-app-modal-status {{
      margin-top: 10px;
      font-size: 0.82rem;
      color: #38bdf8;
      min-height: 18px;
    }}
  </style>

  <button id="roshi-install-app-pill" class="roshi-app-pill" type="button" aria-label="Install {esc_name} as a Local Desktop App">
    <img src="/assets/logo.png" alt="" onerror="this.style.display='none'" />
    <span>Install App</span>
  </button>

  <div id="roshi-install-app-modal" class="roshi-app-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="roshi-install-app-title">
    <div class="roshi-app-modal">
      <div class="roshi-app-modal-head">
        <img src="/assets/logo.png" alt="{esc_name}" onerror="this.style.display='none'" />
        <div>
          <span class="roshi-app-modal-badge">Local Desktop App</span>
          <h3 id="roshi-install-app-title">Install {esc_name} as a Local Desktop App</h3>
        </div>
      </div>
      <p>
        Launch <strong style="color:#e8eef7;">{esc_name}</strong> in its own clean, chromeless desktop window
        from your Start Menu, Applications folder, or Desktop (<span class="roshi-app-url">{esc_url}</span>).
      </p>
      <ul>
        <li>100% local on your machine — zero cloud accounts or browser tab clutter</li>
        <li>Creates a native OS desktop shortcut with your transparent Roshi emblem</li>
        <li>Automatically preferred whenever agents or CLI call <code>open_dashboard()</code></li>
      </ul>
      <div class="roshi-app-modal-actions">
        <button id="roshi-install-app-dismiss" class="roshi-app-btn-dismiss" type="button">Not now</button>
        <button id="roshi-install-app-confirm" class="roshi-app-btn-install" type="button">Install Desktop App</button>
      </div>
      <div id="roshi-install-app-status" class="roshi-app-modal-status"></div>
    </div>
  </div>

  <script>
    (function () {{
      let deferredPwaPrompt = null;
      const modal = document.getElementById("roshi-install-app-modal");
      const pill = document.getElementById("roshi-install-app-pill");
      const btnInstall = document.getElementById("roshi-install-app-confirm");
      const btnDismiss = document.getElementById("roshi-install-app-dismiss");
      const statusEl = document.getElementById("roshi-install-app-status");

      if ("serviceWorker" in navigator) {{
        navigator.serviceWorker.register("/sw.js").catch(() => {{}});
      }}

      window.addEventListener("beforeinstallprompt", (ev) => {{
        ev.preventDefault();
        deferredPwaPrompt = ev;
      }});

      window.addEventListener("appinstalled", () => {{
        deferredPwaPrompt = null;
        if (modal) modal.classList.remove("open");
        if (pill) pill.style.display = "none";
      }});

      function openModal() {{
        if (modal) modal.classList.add("open");
      }}
      function closeModal() {{
        if (modal) modal.classList.remove("open");
      }}

      async function checkAppInstallStatus() {{
        try {{
          const res = await fetch("/api/v1/app/status");
          if (!res.ok) return;
          const st = await res.json();
          if (st.installed) {{
            closeModal();
            if (pill) pill.style.display = "none";
            return;
          }}
          if (st.is_loopback_client === false) {{
            closeModal();
            if (pill) pill.style.display = "none";
            return;
          }}
          if (pill) pill.style.display = "inline-flex";
          const inStandalone = window.matchMedia && window.matchMedia("(display-mode: standalone)").matches;
          if (!st.dismissed && !inStandalone) {{
            setTimeout(openModal, 600);
          }}
        }} catch (_) {{}}
      }}

      if (pill) {{
        pill.addEventListener("click", openModal);
      }}

      if (btnDismiss) {{
        btnDismiss.addEventListener("click", async () => {{
          closeModal();
          try {{
            await fetch("/api/v1/app/dismiss-install", {{
              method: "POST",
              headers: {{ "Content-Type": "application/json" }},
              body: JSON.stringify({{ dismissed: true }}),
            }});
          }} catch (_) {{}}
        }});
      }}

      if (btnInstall) {{
        btnInstall.addEventListener("click", async () => {{
          btnInstall.disabled = true;
          if (statusEl) statusEl.textContent = "Installing local desktop app shortcut…";
          try {{
            if (deferredPwaPrompt) {{
              try {{
                deferredPwaPrompt.prompt();
                await deferredPwaPrompt.userChoice;
              }} catch (_) {{}}
              deferredPwaPrompt = null;
            }}
            const res = await fetch("/api/v1/app/install", {{
              method: "POST",
              headers: {{ "Content-Type": "application/json" }},
              body: JSON.stringify({{ create_desktop_shortcut: true }}),
            }});
            const data = await res.json().catch(() => ({{}}));
            if (res.ok && data.installed) {{
              if (statusEl) statusEl.textContent = "Installed! Desktop app shortcut is ready.";
              if (pill) pill.style.display = "none";
              setTimeout(closeModal, 900);
              if (typeof window.toast === "function") {{
                window.toast("{esc_name} installed as a Local Desktop App");
              }}
            }} else {{
              if (statusEl) statusEl.textContent = data.error || ("Install failed (HTTP " + res.status + ")");
            }}
          }} catch (err) {{
            if (statusEl) statusEl.textContent = "Install failed: " + err.message;
          }} finally {{
            btnInstall.disabled = false;
          }}
        }});
      }}

      if (modal) {{
        modal.addEventListener("click", (ev) => {{
          if (ev.target === modal) closeModal();
        }});
      }}

      checkAppInstallStatus();
    }})();
  </script>
"""
