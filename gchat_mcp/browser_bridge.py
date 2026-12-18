"""Persistent Keep-Alive Live-Browser Session Broker for Roshi's Google Chat MCP.

Routes runtime Google Chat web operations (`list_spaces`, `sync_spaces`, `fetch_messages`,
`send_message`, `refresh_web_session`) through:
1. TWiN's Bridge MV3 extension first (zero CDP, zero permission prompts) when responsive;
2. Live Chrome/Edge `DevToolsActivePort` CDP (`connect_over_cdp` with `--profile-directory`
   auto-spawn, non-blocking Playwright pipe pump, 20s idle auto-detach, and `403`/`exebox-*`
   auto-recovery) second.

Marks every controlled tab with Roshi's visual "Under Agent Control" indicator and restores
everything cleanly on detach without ever closing the user's real browser.
"""

from __future__ import annotations

import asyncio
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any, Callable

_DEFAULT_IDLE_CDP_DETACH_SECONDS = float(os.environ.get("ROSHI_CDP_IDLE_DETACH_SEC", "20"))
IDLE_CDP_DETACH_SECONDS = _DEFAULT_IDLE_CDP_DETACH_SECONDS

from .auth import (
    CHAT_WEB_ORIGIN,
    _wake_live_browser_for_cdp,
    bring_browser_window_to_front,
    detect_live_browser_cdp,
    open_remote_debugging_setup,
    resolve_browser_choice,
)
from .tab_indicator import clear_agent_control_indicator, set_agent_control_indicator


class LiveBrowserUnavailableError(RuntimeError):
    """Raised when no desktop Chromium browser is available for live attach (allows headless fallback)."""


def _is_tab_wedged_error(exc: Exception) -> bool:
    """Return True when an exception indicates a tab is wedged, closed, or blocked by a modal dialog."""
    msg = str(exc or "").lower()
    return any(
        tok in msg
        for tok in (
            "timed out",
            "timeout",
            "cdp.evaluate",
            "scripting.action",
            "no tab with id",
            "target closed",
            "detached",
            "beforeunload",
            "modal dialog",
            "unresponsive",
            "receiving end does not exist",
            "cannot access contents",
        )
    )


def _close_tb_page_safely(page_obj: Any, *, replacement: Any = None) -> None:
    """Clear any agent indicator and close a wedged/replaced TWiN's Bridge tab without raising."""
    if page_obj is None:
        return
    old_tid = int(getattr(page_obj, "tab_id", 0) or 0)
    new_tid = int(getattr(replacement, "tab_id", 0) or 0)
    if old_tid > 0 and new_tid > 0 and old_tid == new_tid:
        return
    try:
        clear_agent_control_indicator(page_obj)
    except Exception:
        pass
    try:
        close_fn = getattr(page_obj, "close", None)
        if callable(close_fn):
            close_fn()
    except Exception:
        pass


class PersistentCDPBridge:
    """Single-thread persistent Playwright CDP + TWiN's Bridge session broker."""

    def __init__(self, *, state_dir: Path | str | None = None) -> None:
        self._state_dir = Path(state_dir).expanduser() if state_dir is not None else None
        self._lock = threading.Lock()
        self._queue: queue.Queue[tuple[Callable[[], Any] | None, threading.Event, list[Any]]] = queue.Queue()
        self._worker_thread: threading.Thread | None = None
        self._pw: Any = None
        self._cdp_browser: Any = None
        self._cdp_browser_id: str = ""
        self._cdp_ws_url: str = ""
        self._page: Any = None
        self._opened_temp_tab: bool = False
        self._connected_at: float = 0.0
        self._last_used_at: float = 0.0
        self._reuse_count: int = 0
        self._closed: bool = False
        self._tb_session_id: str = ""
        self._tb_page: Any = None
        self._tb_ctx: Any = None

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._worker_thread is not None and self._worker_thread.is_alive():
                return
            self._closed = False
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                daemon=True,
                name="roshi-gchat-cdp-bridge",
            )
            self._worker_thread.start()

    def _pump_playwright_on_worker(self) -> None:
        """Drain Playwright's ProactorEventLoop / node.exe stdout pipe with zero CDP traffic.

        Without continuous pumping, Windows stdio pipes between Python and Playwright's
        node.exe fill up while the worker sits idle, blocking node.exe from replying
        `Runtime.runIfWaitingForDebugger` to Chrome's `Target.setAutoAttach` and
        freezing all new tabs/navigations in the user's Chrome browser.
        """
        if self._pw is None:
            return
        sync_fn = getattr(self._pw, "_sync", None)
        if callable(sync_fn):
            try:
                sync_fn(asyncio.sleep(0.05))
                return
            except Exception:
                pass
        time.sleep(0.05)

    def _start_playwright_clean(self) -> Any:
        from playwright.sync_api import sync_playwright

        saved: dict[str, str] = {}
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            if var in os.environ:
                saved[var] = os.environ.pop(var)
        try:
            return sync_playwright().start()
        finally:
            os.environ.update(saved)

    def _effective_idle_cdp_detach_seconds(self) -> float:
        if IDLE_CDP_DETACH_SECONDS != _DEFAULT_IDLE_CDP_DETACH_SECONDS:
            return float(IDLE_CDP_DETACH_SECONDS)
        from .config_store import get_effective_float

        return get_effective_float(
            "cdp_idle_detach_sec",
            state_dir=self._state_dir,
            default=float(IDLE_CDP_DETACH_SECONDS),
        )

    def _worker_loop(self) -> None:
        while True:
            if self._cdp_browser is not None:
                try:
                    fn, done_ev, box = self._queue.get(timeout=0.05)
                except queue.Empty:
                    idle_for = time.time() - (self._last_used_at or self._connected_at or time.time())
                    detach_sec = self._effective_idle_cdp_detach_seconds()
                    if detach_sec > 0 and idle_for >= detach_sec:
                        self._teardown_on_worker()
                    else:
                        self._pump_playwright_on_worker()
                    continue
            else:
                fn, done_ev, box = self._queue.get()
            if fn is None:
                self._teardown_on_worker()
                done_ev.set()
                return
            try:
                box.append((True, fn()))
            except Exception as exc:
                box.append((False, exc))
            finally:
                if self._cdp_browser is not None:
                    self._last_used_at = time.time()
                done_ev.set()

    def _dispatch(self, fn: Callable[[], Any], *, timeout: float = 300.0) -> Any:
        self._ensure_worker()
        done_ev = threading.Event()
        box: list[Any] = []
        self._queue.put((fn, done_ev, box))
        if not done_ev.wait(timeout=timeout):
            raise TimeoutError(f"Persistent browser bridge operation timed out after {timeout:.0f}s.")
        ok, payload = box[0]
        if ok:
            return payload
        raise payload

    def _is_cdp_alive_on_worker(self, browser_id: str) -> bool:
        if self._cdp_browser is None or self._cdp_browser_id != browser_id:
            return False
        try:
            if hasattr(self._cdp_browser, "is_connected") and not self._cdp_browser.is_connected():
                return False
            _ = self._cdp_browser.contexts
            return True
        except Exception:
            return False

    def _is_page_usable_on_worker(self) -> bool:
        if self._page is None:
            return False
        try:
            if hasattr(self._page, "is_closed") and self._page.is_closed():
                return False
            _ = self._page.url
            return True
        except Exception:
            return False

    def _disconnect_cdp_on_worker(self) -> None:
        if self._page is not None:
            try:
                clear_agent_control_indicator(self._page)
            except Exception:
                pass
        if self._cdp_browser is not None:
            try:
                self._cdp_browser.close()
            except Exception:
                pass
        self._cdp_browser = None
        self._cdp_browser_id = ""
        self._cdp_ws_url = ""
        self._page = None
        self._opened_temp_tab = False

    def _teardown_on_worker(self) -> None:
        self._disconnect_cdp_on_worker()
        if self._pw is not None:
            try:
                self._pw.stop()
            except Exception:
                pass
            self._pw = None

    def _ensure_connected_on_worker(
        self,
        browser_id: str,
        *,
        target_url: str = f"{CHAT_WEB_ORIGIN}/u/0/",
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> tuple[Any, Any]:
        bid = (browser_id or "chrome").strip().lower() or "chrome"
        if self._pw is None:
            self._pw = self._start_playwright_clean()

        if self._is_cdp_alive_on_worker(bid):
            self._reuse_count += 1
        else:
            self._disconnect_cdp_on_worker()
            live_cdp = detect_live_browser_cdp(bid)
            if live_cdp is None:
                try:
                    chosen = resolve_browser_choice(bid, state_dir=self._state_dir, require_chromium=True)
                except ValueError as exc:
                    raise LiveBrowserUnavailableError(str(exc)) from exc
                if chosen.get("source") == "fallback":
                    raise LiveBrowserUnavailableError("No system Chromium browser installed for live CDP attach.")
                live_cdp = _wake_live_browser_for_cdp(
                    bid,
                    wake_url=target_url,
                    state_dir=self._state_dir,
                    profile_directory=profile_directory,
                    account_hint=account_hint,
                )
            if live_cdp is None:
                guide = open_remote_debugging_setup(
                    bid,
                    state_dir=self._state_dir,
                    force_open=True,
                )
                raise PermissionError(
                    f"Google Chat uses your live {guide['browser_name']} profile, "
                    f"but remote debugging is not active. Automatically opened {guide['inspect_url']} — "
                    "check 'Allow remote debugging for this browser instance', then retry and click 'Allow' once."
                )
            bring_browser_window_to_front(bid, state_dir=self._state_dir)
            try:
                self._cdp_browser = self._pw.chromium.connect_over_cdp(
                    str(live_cdp["ws_url"]),
                    timeout=60_000,
                )
            except Exception as exc:
                err_low = str(exc).lower()
                if any(tok in err_low for tok in ("403", "forbidden", "websocket", "refused", "timeout", "rejected")):
                    guide = open_remote_debugging_setup(
                        bid,
                        state_dir=self._state_dir,
                        force_open=True,
                    )
                    raise PermissionError(
                        f"{guide['browser_name']} rejected the live CDP attach (Chrome 144+ returned 403 Forbidden / approval required). "
                        f"Automatically opened {guide['inspect_url']} — verify 'Allow remote debugging for this browser instance' "
                        "is checked, then retry and click 'Allow' once (the connection will then stay open for reuse)."
                    ) from exc
                raise
            self._cdp_browser_id = bid
            self._cdp_ws_url = str(live_cdp["ws_url"])
            self._connected_at = time.time()

        context = (
            self._cdp_browser.contexts[0]
            if getattr(self._cdp_browser, "contexts", None)
            else self._cdp_browser.new_context()
        )
        if not self._is_page_usable_on_worker():
            existing_pages = list(getattr(context, "pages", []) or [])
            target_prefix = target_url.rstrip("/").lower()
            reusable = next(
                (
                    pg
                    for pg in existing_pages
                    if str(getattr(pg, "url", "") or "").lower().startswith(target_prefix)
                ),
                None,
            )
            if reusable is None:
                reusable = next(
                    (
                        pg
                        for pg in existing_pages
                        if (
                            str(getattr(pg, "url", "") or "").lower().startswith(CHAT_WEB_ORIGIN)
                            or "mail.google.com/chat" in str(getattr(pg, "url", "") or "").lower()
                        )
                    ),
                    None,
                )
            if reusable is not None:
                self._page = reusable
                self._opened_temp_tab = False
            else:
                self._page = context.new_page()
                self._opened_temp_tab = True

        self._last_used_at = time.time()
        return context, self._page

    def _run_via_twin_bridge(
        self,
        browser_id: str,
        callback: Callable[[Any, Any, str], Any],
        *,
        target_url: str,
        status_text: str,
        keep_watching_badge: bool,
        profile_directory: str | None,
        account_hint: str | None,
        allow_fresh_tab_retry: bool = False,
    ) -> tuple[bool, Any]:
        """Try executing `callback(context, page, 'twin_bridge')` through TWiN's Bridge MV3 extension first."""
        try:
            from .twin_bridge_client import (
                TwinBridgeClient,
                TwinBridgeInstalledButUnavailableError,
                _cdp_fallback_forced_by_env,
                ensure_twin_bridge_session,
            )
        except Exception:
            return False, None

        sess = ensure_twin_bridge_session(
            target_url,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id="roshi-google-chat-mcp",
            wake_if_closed=True,
            raise_if_installed=True,
            state_dir=self._state_dir,
        )
        if sess is None:
            return False, None

        tb_client = TwinBridgeClient(
            mcp_id="roshi-google-chat-mcp",
            session_id=str(sess.get("session_id") or ""),
            browser_id=str(sess.get("browser") or browser_id),
            profile_directory=str(sess.get("profile_directory") or profile_directory or ""),
            account_hint=account_hint or "",
            state_dir=self._state_dir,
        )
        if not tb_client.ping(timeout=3.0):
            if _cdp_fallback_forced_by_env(state_dir=self._state_dir, account=account_hint):
                return False, None
            raise TwinBridgeInstalledButUnavailableError(
                "TWiN's Bridge session connected in Server Manager but did not answer ping within 3s; "
                "not falling back to Chrome remote debugging."
            )

        excluded_tab_ids: set[int] = set()
        match_prefixes = [f"{CHAT_WEB_ORIGIN}/", "https://mail.google.com/chat"]
        stale_cached_page: Any = None

        def _acquire_tab(*, force_new: bool = False) -> tuple[Any, Any, bool]:
            nonlocal stale_cached_page
            if (
                not force_new
                and self._tb_page is not None
                and self._tb_ctx is not None
                and self._tb_session_id == str(sess.get("session_id") or "")
                and not self._tb_page.is_closed()
            ):
                cached_tid = int(getattr(self._tb_page, "tab_id", 0) or 0)
                if cached_tid not in excluded_tab_ids:
                    resp_fn = getattr(self._tb_page, "is_responsive", None)
                    if not callable(resp_fn) or resp_fn(timeout=3.5):
                        return self._tb_ctx, self._tb_page, False
                    if cached_tid > 0:
                        excluded_tab_ids.add(cached_tid)
                stale_cached_page = self._tb_page
                self._tb_page = None
                self._tb_ctx = None

            open_kwargs: dict[str, Any] = {
                "match_prefixes": match_prefixes,
                "activate": False,
                "service_name": "Roshi Chat",
                "status_text": status_text,
                "close_wedged_tabs": True,
            }
            if excluded_tab_ids:
                open_kwargs["exclude_tab_ids"] = excluded_tab_ids
            if force_new:
                open_kwargs["force_new"] = True
            return tb_client.open_context_and_page(target_url, **open_kwargs)

        opened_new = False
        used_force_new = False
        callback_failed = False
        tb_ctx: Any = None
        tb_page: Any = None
        try:
            try:
                tb_ctx, tb_page, opened_new = _acquire_tab(force_new=False)
            except TwinBridgeInstalledButUnavailableError:
                self._tb_page = None
                self._tb_ctx = None
                raise
            except Exception as first_open_exc:
                # If opening/reusing an existing tab failed (e.g., wedged modal dialog), retry once with a fresh tab.
                self._tb_page = None
                self._tb_ctx = None
                try:
                    used_force_new = True
                    tb_ctx, tb_page, opened_new = _acquire_tab(force_new=True)
                except TwinBridgeInstalledButUnavailableError:
                    raise
                except Exception as fresh_exc:
                    if _cdp_fallback_forced_by_env(state_dir=self._state_dir, account=account_hint):
                        return False, None
                    raise TwinBridgeInstalledButUnavailableError(
                        f"TWiN's Bridge is connected for {browser_id}, but could not open a healthy Google Chat tab "
                        f"({fresh_exc or first_open_exc}); refusing to fall back to Chrome's remote debugging prompt."
                    ) from fresh_exc

            if stale_cached_page is not None:
                _close_tb_page_safely(stale_cached_page, replacement=tb_page)
                stale_cached_page = None

            self._tb_session_id = str(tb_client.session_id or sess.get("session_id") or "")
            self._tb_ctx = tb_ctx
            self._tb_page = tb_page
            self._cdp_browser_id = str(sess.get("browser") or browser_id)
            if not self._connected_at:
                self._connected_at = time.time()
            self._last_used_at = time.time()
            self._reuse_count += 1

            try:
                set_agent_control_indicator(tb_page, status_text, mode="active")
                result = callback(tb_ctx, tb_page, "twin_bridge")
                return True, result
            except Exception as cb_exc:
                callback_failed = True
                if allow_fresh_tab_retry and not opened_new and _is_tab_wedged_error(cb_exc):
                    bad_page = tb_page
                    bad_tid = int(getattr(bad_page, "tab_id", 0) or 0)
                    if bad_tid > 0:
                        excluded_tab_ids.add(bad_tid)
                    self._tb_page = None
                    self._tb_ctx = None
                    used_force_new = True
                    tb_ctx, tb_page, retry_opened_new = _acquire_tab(force_new=True)
                    opened_new = bool(retry_opened_new)
                    # Close the wedged tab only after the replacement tab is open so Chrome never closes the window.
                    _close_tb_page_safely(bad_page, replacement=tb_page)
                    self._tb_session_id = str(tb_client.session_id or sess.get("session_id") or "")
                    self._tb_ctx = tb_ctx
                    self._tb_page = tb_page
                    callback_failed = False
                    try:
                        set_agent_control_indicator(tb_page, status_text, mode="active")
                        result = callback(tb_ctx, tb_page, "twin_bridge")
                        return True, result
                    except Exception:
                        callback_failed = True
                        raise
                raise
        except Exception:
            callback_failed = True
            raise
        finally:
            if stale_cached_page is not None:
                _close_tb_page_safely(stale_cached_page, replacement=self._tb_page)
                stale_cached_page = None
            should_close_retry_tab = tb_page is not None and (
                (used_force_new and (callback_failed or not keep_watching_badge))
                or (opened_new and callback_failed)
            )
            if should_close_retry_tab:
                if self._tb_page is tb_page:
                    self._tb_page = None
                    self._tb_ctx = None
                _close_tb_page_safely(tb_page)
            try:
                if self._tb_page is not None:
                    if keep_watching_badge:
                        set_agent_control_indicator(self._tb_page, "Connected · Ready", mode="watching")
                    else:
                        clear_agent_control_indicator(self._tb_page)
            except Exception:
                pass

    def run_on_live_tab(
        self,
        browser_id: str,
        callback: Callable[[Any, Any, str], Any],
        *,
        target_url: str = f"{CHAT_WEB_ORIGIN}/u/0/",
        status_text: str = "Agent Active",
        keep_watching_badge: bool = True,
        timeout: float = 300.0,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        allow_fresh_tab_retry: bool = False,
    ) -> Any:
        """Run `callback(context, page, transport)` via TWiN's Bridge when responsive, else persistent CDP."""
        handled, tb_result = self._run_via_twin_bridge(
            browser_id,
            callback,
            target_url=target_url,
            status_text=status_text,
            keep_watching_badge=keep_watching_badge,
            profile_directory=profile_directory,
            account_hint=account_hint,
            allow_fresh_tab_retry=allow_fresh_tab_retry,
        )
        if handled:
            return tb_result

        def _task() -> Any:
            context, page = self._ensure_connected_on_worker(
                browser_id,
                target_url=target_url,
                profile_directory=profile_directory,
                account_hint=account_hint,
            )
            set_agent_control_indicator(page, status_text, mode="active")
            try:
                return callback(context, page, "live_browser_cdp")
            except Exception:
                if not self._is_cdp_alive_on_worker(browser_id):
                    self._disconnect_cdp_on_worker()
                raise
            finally:
                if self._is_page_usable_on_worker():
                    if keep_watching_badge:
                        set_agent_control_indicator(
                            self._page,
                            "Connected · Ready",
                            mode="watching",
                        )
                    else:
                        clear_agent_control_indicator(self._page)

        return self._dispatch(_task, timeout=timeout)

    def status(self) -> dict[str, Any]:
        """Return safe status metadata (NEVER exposes `ws_url`)."""
        connected = bool(self._tb_page is not None and not self._tb_page.is_closed())
        if not connected and self._worker_thread is not None and self._worker_thread.is_alive() and self._cdp_browser is not None:
            try:
                connected = bool(
                    self._dispatch(lambda: self._is_cdp_alive_on_worker(self._cdp_browser_id), timeout=3.0)
                )
            except Exception:
                connected = False
        return {
            "connected": connected,
            "transport": "twin_bridge" if (self._tb_page is not None and not self._tb_page.is_closed()) else "live_cdp",
            "browser": self._cdp_browser_id or "",
            "reuse_count": self._reuse_count,
            "connected_at": self._connected_at or None,
            "last_used_at": self._last_used_at or None,
            "has_parked_tab": bool(connected and (self._tb_page is not None or self._page is not None)),
        }

    def close(self) -> None:
        """Cleanly detach CDP/bridge and restore the tab's original favicon/title/theme-color without closing Chrome."""
        if self._tb_page is not None:
            try:
                clear_agent_control_indicator(self._tb_page)
            except Exception:
                pass
            self._tb_page = None
            self._tb_ctx = None
            self._tb_session_id = ""
        with self._lock:
            if self._worker_thread is None or not self._worker_thread.is_alive():
                return
            self._closed = True
        done_ev = threading.Event()
        self._queue.put((None, done_ev, []))
        done_ev.wait(timeout=5.0)
