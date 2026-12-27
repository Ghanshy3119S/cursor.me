"""Native Windows desktop window for cursor.me powered by Edge WebView2 (pywebview).

Zero external browser chrome, zero Brave/Chrome popups, zero separate browser profile:
runs directly inside cursor.me.exe with its own taskbar icon, dark Win11 titlebar,
and close-to-tray behavior.
"""

from __future__ import annotations

import ctypes
import os
import threading
import time
from pathlib import Path
from typing import Callable

from .config import APP_NAME, BUNDLE_DIR, DATA_DIR


def is_native_webview_available() -> bool:
    """Return True if pywebview is importable (WebView2 runtime checked on start)."""
    try:
        import webview  # noqa: F401
        return True
    except Exception:
        return False


def _apply_win32_polish(ico_path: Path, title: str = APP_NAME) -> None:
    """Enable Windows 11 dark title bar + stamp transparent cursor.me icon onto hwnd."""
    if os.name != "nt":
        return
    try:
        u = ctypes.windll.user32
        dwm = ctypes.windll.dwmapi
        VP = ctypes.c_void_p
        u.FindWindowW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
        u.FindWindowW.restype = VP
        u.EnumWindows.argtypes = [ctypes.c_void_p, ctypes.c_ssize_t]
        u.GetWindowTextW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_int]
        u.IsWindowVisible.argtypes = [VP]
        u.SendMessageW.argtypes = [VP, ctypes.c_uint, ctypes.c_size_t, VP]
        u.LoadImageW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        u.LoadImageW.restype = VP
        u.GetSystemMetrics.argtypes = [ctypes.c_int]
        u.GetSystemMetrics.restype = ctypes.c_int

        h_big = u.LoadImageW(None, str(ico_path), 1, u.GetSystemMetrics(11), u.GetSystemMetrics(12), 0x10) if ico_path.exists() else None
        h_sml = u.LoadImageW(None, str(ico_path), 1, u.GetSystemMetrics(49), u.GetSystemMetrics(50), 0x10) if ico_path.exists() else None

        buf = ctypes.create_unicode_buffer(128)
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_int, VP, ctypes.c_ssize_t)
        found: list[int] = []

        def _cb(hw, _lp):
            u.GetWindowTextW(hw, buf, 128)
            if buf.value.strip().lower() == title.lower():
                found.append(int(hw))
            return 1

        u.EnumWindows(WNDENUMPROC(_cb), 0)
        for hw in found:
            dark = ctypes.c_int(1)
            # DWMWA_USE_IMMERSIVE_DARK_MODE (20 on Win11 / newer Win10, 19 on older Win10)
            for attr in (20, 19):
                try:
                    dwm.DwmSetWindowAttribute(VP(hw), ctypes.c_uint(attr), ctypes.byref(dark), ctypes.sizeof(dark))
                except Exception:
                    pass
            # Subtle obsidian titlebar caption tint (#030406 -> BGR 0x00060403)
            try:
                cap = ctypes.c_int(0x00060403)
                dwm.DwmSetWindowAttribute(VP(hw), ctypes.c_uint(35), ctypes.byref(cap), ctypes.sizeof(cap))
            except Exception:
                pass
            if h_big:
                u.SendMessageW(VP(hw), 0x0080, 1, h_big)
            if h_sml:
                u.SendMessageW(VP(hw), 0x0080, 0, h_sml)
    except Exception:
        pass


class NativeWebViewWindow:
    """Thread-safe native WebView2 desktop app host (close hides to tray)."""

    def __init__(
        self,
        url: str,
        title: str = APP_NAME,
        start_hidden: bool = False,
        on_hide_to_tray: Callable[[], None] | None = None,
    ) -> None:
        self._url = url
        self._title = title
        self._start_hidden = start_hidden
        self._on_hide_to_tray = on_hide_to_tray
        self._window = None
        self._visible = not start_hidden
        self._allow_close = False
        self._ready = threading.Event()
        self._lock = threading.Lock()
        self._ico = BUNDLE_DIR / "cursor_me.ico"
        if not self._ico.exists():
            alt = BUNDLE_DIR / "web_ui" / "cursor_me.ico"
            if alt.exists():
                self._ico = alt

    @property
    def is_visible(self) -> bool:
        with self._lock:
            return self._visible

    def show(self) -> None:
        w = self._window
        if w is None:
            return
        try:
            w.show()
            try:
                w.restore()
            except Exception:
                pass
            with self._lock:
                self._visible = True
            threading.Thread(target=self._polish_async, daemon=True, name="cursor-me-win-polish").start()
        except Exception:
            pass

    def hide(self) -> None:
        w = self._window
        if w is None:
            return
        try:
            w.hide()
            with self._lock:
                self._visible = False
        except Exception:
            pass

    def toggle_visible(self) -> None:
        if self.is_visible:
            self.hide()
        else:
            self.show()

    def quit(self) -> None:
        """Allow real window destruction and unblock run_blocking()."""
        with self._lock:
            self._allow_close = True
            self._visible = False
        w = self._window
        if w is not None:
            try:
                w.destroy()
            except Exception:
                pass

    def _polish_async(self) -> None:
        for delay in (0.05, 0.25, 0.7):
            time.sleep(delay)
            _apply_win32_polish(self._ico, self._title)

    def run_blocking(self) -> bool:
        """Create and run the native WebView2 loop on the main thread.

        Returns False only if WebView2 / pywebview failed to initialize so the
        caller can fall back gracefully.
        """
        try:
            import webview
        except Exception:
            return False

        try:
            if hasattr(webview, "settings") and isinstance(webview.settings, dict):
                webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
                webview.settings["ALLOW_DOWNLOADS"] = True

            storage = DATA_DIR / "webview2"
            storage.mkdir(parents=True, exist_ok=True)

            win = webview.create_window(
                self._title,
                url=self._url,
                width=1020,
                height=740,
                min_size=(820, 580),
                hidden=self._start_hidden,
                background_color="#05060a",
                text_select=True,
                zoomable=False,
            )
            if win is None:
                return False
            self._window = win

            def _on_closing():
                with self._lock:
                    allow = self._allow_close
                if allow:
                    return True
                # Close button hides cleanly to tray — keeps guardian running!
                try:
                    win.hide()
                except Exception:
                    pass
                with self._lock:
                    self._visible = False
                if self._on_hide_to_tray is not None:
                    try:
                        self._on_hide_to_tray()
                    except Exception:
                        pass
                return False

            def _on_shown():
                self._ready.set()
                with self._lock:
                    self._visible = True
                threading.Thread(target=self._polish_async, daemon=True, name="cursor-me-win-polish").start()

            def _on_loaded():
                self._ready.set()
                threading.Thread(target=self._polish_async, daemon=True, name="cursor-me-win-polish").start()

            win.events.closing += _on_closing
            win.events.shown += _on_shown
            win.events.loaded += _on_loaded

            ico_arg = str(self._ico) if self._ico.exists() else None
            webview.start(
                gui="edgechromium",
                private_mode=False,
                storage_path=str(storage),
                icon=ico_arg,
            )
            return True
        except Exception as exc:
            try:
                import traceback
                from .config import LOGS_DIR
                LOGS_DIR.mkdir(parents=True, exist_ok=True)
                with (LOGS_DIR / "runtime_errors.log").open("a", encoding="utf-8") as f:
                    f.write(f"\n[NativeWebViewWindow]\n{''.join(traceback.format_exception(exc))}\n")
            except OSError:
                pass
            return False
