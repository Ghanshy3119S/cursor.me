"""Windows system tray integration (pystray), animated icon loop, console Show/Hide, and toasts."""

from __future__ import annotations

import ctypes
import os
import subprocess
import threading
import time
from typing import Callable

from .config import APP_NAME, LOGS_DIR, TOAST_COOLDOWN_S
from .icon import (
    STATE_CRAWLING,
    STATE_HEALING,
    get_animation_spec,
    render_cursor_me_frame,
)
from .idle_power import MODE_QUIET, MODE_SLEEP, get_power_mode
from .models import Alert, MonitorSnapshot

# Win32 ShowWindow constants
_SW_HIDE = 0
_SW_SHOW = 5
_SW_RESTORE = 9


def set_console_title(title: str = f"{APP_NAME} — Network Guardian") -> None:
    if os.name == "nt":
        try:
            ctypes.windll.kernel32.SetConsoleTitleW(title)
        except Exception:
            pass


def _get_console_hwnd() -> int:
    if os.name != "nt":
        return 0
    try:
        return int(ctypes.windll.kernel32.GetConsoleWindow() or 0)
    except Exception:
        return 0


def is_console_visible() -> bool:
    hwnd = _get_console_hwnd()
    if not hwnd:
        return False
    try:
        return bool(ctypes.windll.user32.IsWindowVisible(hwnd))
    except Exception:
        return False


def hide_console() -> bool:
    hwnd = _get_console_hwnd()
    if not hwnd:
        return False
    try:
        ctypes.windll.user32.ShowWindow(hwnd, _SW_HIDE)
        return True
    except Exception:
        return False


def show_console() -> bool:
    hwnd = _get_console_hwnd()
    if not hwnd:
        return False
    try:
        ctypes.windll.user32.ShowWindow(hwnd, _SW_RESTORE)
        ctypes.windll.user32.ShowWindow(hwnd, _SW_SHOW)
        ctypes.windll.user32.SetForegroundWindow(hwnd)
        return True
    except Exception:
        return False


def open_logs_folder() -> None:
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            os.startfile(str(LOGS_DIR))  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", str(LOGS_DIR)])
    except Exception:
        pass


class CursorMeTray:
    """Taskbar system tray icon with smooth state-reactive frame animation."""

    def __init__(
        self,
        get_snapshot: Callable[[], MonitorSnapshot],
        on_crawl: Callable[[], object],
        on_heal: Callable[[], object],
        on_joke: Callable[[], str],
        on_toggle_mute: Callable[[], bool],
        on_quit: Callable[[], None],
        has_console: bool = True,
        is_animated: Callable[[], bool] | None = None,
        on_toggle_animate: Callable[[], bool] | None = None,
        is_overlay_enabled: Callable[[], bool] | None = None,
        on_toggle_overlay: Callable[[], bool] | None = None,
        on_show_bubble: Callable[[], object] | None = None,
        on_toggle_lockdown: Callable[[], object] | None = None,
        is_cursor_glow_enabled: Callable[[], bool] | None = None,
        on_toggle_cursor_glow: Callable[[], bool] | None = None,
        on_toggle_ui: Callable[[], object] | None = None,
    ) -> None:
        self._get_snapshot = get_snapshot
        self._on_crawl = on_crawl
        self._on_heal = on_heal
        self._on_joke = on_joke
        self._on_toggle_mute = on_toggle_mute
        self._on_quit = on_quit
        self._has_console = has_console
        self._is_animated = is_animated or (lambda: True)
        self._on_toggle_animate = on_toggle_animate
        self._is_overlay_enabled = is_overlay_enabled or (lambda: True)
        self._on_toggle_overlay = on_toggle_overlay
        self._on_show_bubble = on_show_bubble
        self._on_toggle_lockdown = on_toggle_lockdown
        self._is_cursor_glow_enabled = is_cursor_glow_enabled or (lambda: True)
        self._on_toggle_cursor_glow = on_toggle_cursor_glow
        self._on_toggle_ui = on_toggle_ui

        self._icon = None
        self._last_state: str | None = None
        self._frame_idx = 0
        self._heal_flash_until = 0.0
        self._last_title_ts = 0.0
        self._last_toast_ts: dict[str, float] = {}
        self._running = False
        self._lock = threading.Lock()
        self._updater_thread: threading.Thread | None = None

    def trigger_heal_flash(self, duration_s: float = 2.4) -> None:
        """Briefly switch the animated tray icon into bright emerald healing mode."""
        with self._lock:
            self._heal_flash_until = max(self._heal_flash_until, time.time() + duration_s)

    def _current_visual_state(self, snap: MonitorSnapshot) -> str:
        with self._lock:
            if time.time() < self._heal_flash_until:
                return STATE_HEALING
        if snap.crawling:
            return STATE_CRAWLING
        return snap.threat_level.value

    def _build_tooltip(self, snap: MonitorSnapshot) -> str:
        hp = int(round(snap.healing_factor))
        state = "SNIFFING LAN" if snap.crawling else snap.threat_level.value
        tip = (
            f"{APP_NAME} [{state}] | "
            f"HP {hp}% | {snap.external_connections} ext | {len(snap.lan_devices)} LAN"
        )
        if snap.active_alert_count:
            tip += f" | {snap.active_alert_count} alert(s)!"
        return tip[:120]

    def _toggle_console(self, icon=None, item=None) -> None:
        if self._on_toggle_ui is not None:
            self._on_toggle_ui()
            return
        if not self._has_console:
            return
        if is_console_visible():
            hide_console()
        else:
            show_console()

    def _menu_crawl(self, icon=None, item=None) -> None:
        self._on_crawl()
        self.notify(f"{APP_NAME}", "Scanning local subnet for active hosts...", force=True)

    def _menu_heal(self, icon=None, item=None) -> None:
        self._on_heal()
        self.trigger_heal_flash()

    def _menu_joke(self, icon=None, item=None) -> None:
        joke = self._on_joke()
        self.notify(f"{APP_NAME} Says", joke, force=True)

    def _menu_mute(self, icon=None, item=None) -> None:
        self._on_toggle_mute()

    def _menu_toggle_animate(self, icon=None, item=None) -> None:
        if self._on_toggle_animate:
            self._on_toggle_animate()

    def _menu_toggle_overlay(self, icon=None, item=None) -> None:
        if self._on_toggle_overlay:
            self._on_toggle_overlay()

    def _menu_show_bubble(self, icon=None, item=None) -> None:
        if self._on_show_bubble:
            self._on_show_bubble()

    def _menu_toggle_lockdown(self, icon=None, item=None) -> None:
        if self._on_toggle_lockdown:
            self._on_toggle_lockdown()

    def _menu_toggle_cursor_glow(self, icon=None, item=None) -> None:
        if self._on_toggle_cursor_glow:
            self._on_toggle_cursor_glow()

    def _is_cursor_glow_checked(self, item=None) -> bool:
        try:
            return bool(self._is_cursor_glow_enabled())
        except Exception:
            return True

    def _is_overlay_checked(self, item=None) -> bool:
        try:
            return bool(self._is_overlay_enabled())
        except Exception:
            return True

    def _lockdown_menu_label(self, item=None) -> str:
        try:
            if self._get_snapshot().lockdown_active:
                return "Lift Lockdown (Undo Firewall Rules)"
        except Exception:
            pass
        return "Lockdown Mode (Block Ports + Tor)"

    def _menu_open_logs(self, icon=None, item=None) -> None:
        open_logs_folder()

    def _menu_quit(self, icon=None, item=None) -> None:
        self.stop()
        self._on_quit()

    def _is_muted_checked(self, item=None) -> bool:
        try:
            return self._get_snapshot().muted
        except Exception:
            return False

    def _is_animate_checked(self, item=None) -> bool:
        try:
            return bool(self._is_animated())
        except Exception:
            return True

    def _console_menu_label(self, item=None) -> str:
        if self._on_toggle_ui is not None:
            return "Open / Hide cursor.me"
        if not self._has_console:
            return "CMD Console (unavailable)"
        return "Hide CMD Console" if is_console_visible() else "Show CMD Console"

    def _create_icon(self):
        import pystray

        snap = self._get_snapshot()
        state = self._current_visual_state(snap)
        image = render_cursor_me_frame(state, frame_idx=0, size=64)
        self._last_state = state
        self._frame_idx = 0

        menu_items = []
        if self._has_console or self._on_toggle_ui is not None:
            menu_items.append(
                pystray.MenuItem(self._console_menu_label, self._toggle_console, default=True)
            )
        menu_items.extend(
            [
                pystray.MenuItem("Scan Local Network", self._menu_crawl),
                pystray.MenuItem("Clear Open Alerts", self._menu_heal),
                pystray.MenuItem("Preview Cursor Popup", self._menu_show_bubble),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem(self._lockdown_menu_label, self._menu_toggle_lockdown),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem(
                    "Cursor AI Glow (Network Apps)",
                    self._menu_toggle_cursor_glow,
                    checked=self._is_cursor_glow_checked,
                ),
                pystray.MenuItem(
                    "Thought Bubble Overlay",
                    self._menu_toggle_overlay,
                    checked=self._is_overlay_checked,
                ),
                pystray.MenuItem(
                    "Animate Tray Icon",
                    self._menu_toggle_animate,
                    checked=self._is_animate_checked,
                ),
                pystray.MenuItem("Mute Notifications", self._menu_mute, checked=self._is_muted_checked),
                pystray.MenuItem("Open Logs Folder", self._menu_open_logs),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem(f"Quit {APP_NAME}", self._menu_quit),
            ]
        )

        return pystray.Icon(
            name=APP_NAME,
            icon=image,
            title=self._build_tooltip(snap),
            menu=pystray.Menu(*menu_items),
        )

    def _animate_loop(self) -> None:
        while self._running:
            icon = self._icon
            if icon is None or not self._running:
                break

            sleep_s = 0.34
            try:
                snap = self._get_snapshot()
                now = time.time()

                # Update tooltip roughly every 2s so we don't spam title modifications
                if (now - self._last_title_ts) >= 2.0:
                    icon.title = self._build_tooltip(snap)
                    self._last_title_ts = now

                state = self._current_visual_state(snap)
                frame_count, interval_s = get_animation_spec(state)
                animate = self._is_animated()
                pmode = get_power_mode()

                if state != self._last_state:
                    self._last_state = state
                    self._frame_idx = 0
                    icon.icon = render_cursor_me_frame(state, frame_idx=0, size=64)
                elif animate and pmode != MODE_SLEEP:
                    self._frame_idx = (self._frame_idx + 1) % frame_count
                    icon.icon = render_cursor_me_frame(state, frame_idx=self._frame_idx, size=64)
                elif self._frame_idx != 0 and (pmode == MODE_SLEEP or not animate):
                    self._frame_idx = 0
                    icon.icon = render_cursor_me_frame(state, frame_idx=0, size=64)

                sleep_s = 1.6 if pmode == MODE_SLEEP else 0.55 if pmode == MODE_QUIET else (interval_s if animate else 0.75)
            except Exception:
                sleep_s = 0.5

            time.sleep(sleep_s)

    def start_background(self) -> bool:
        """Start the animated tray icon in a daemon background thread."""
        try:
            import pystray  # noqa: F401
        except ImportError:
            return False

        self._running = True
        ready = threading.Event()

        def _runner() -> None:
            try:
                self._icon = self._create_icon()
                self._updater_thread = threading.Thread(
                    target=self._animate_loop, daemon=True, name="cursor-me-tray-anim"
                )
                self._updater_thread.start()
                ready.set()
                self._icon.run()
            except Exception:
                self._running = False
                ready.set()

        threading.Thread(target=_runner, daemon=True, name="cursor-me-tray").start()
        ready.wait(timeout=3.0)
        return self._running

    def run_blocking(self) -> None:
        """Run the animated tray icon on the current thread."""
        self._running = True
        self._icon = self._create_icon()
        self._updater_thread = threading.Thread(
            target=self._animate_loop, daemon=True, name="cursor-me-tray-anim"
        )
        self._updater_thread.start()
        try:
            self._icon.run()
        finally:
            self._running = False

    def notify(self, title: str, message: str, dedup_key: str = "", force: bool = False) -> None:
        """Show a rate-limited native Windows notification balloon/toast."""
        icon = self._icon
        if icon is None or not self._running:
            return
        try:
            if not force and self._get_snapshot().muted:
                return
        except Exception:
            pass

        now = time.time()
        key = dedup_key or title
        with self._lock:
            last = self._last_toast_ts.get(key, 0.0)
            if not force and (now - last) < TOAST_COOLDOWN_S:
                return
            self._last_toast_ts[key] = now

        try:
            clean_title = (title or APP_NAME)[:60]
            clean_msg = (message or "")[:240]
            icon.notify(clean_msg, clean_title)
        except Exception:
            pass

    def notify_alert(self, alert: Alert) -> None:
        tag = f"[{alert.severity.value}] "
        prefix = "SIM " if alert.simulated else ""
        self.notify(
            title=f"{APP_NAME} {prefix}{tag}".strip(),
            message=f"{alert.title}\n{alert.quip}",
            dedup_key=alert.kind,
        )

    def get_icon_rect(self) -> tuple[int, int, int, int] | None:
        """Return exact (left, top, right, bottom) screen rect of our tray icon via Shell_NotifyIconGetRect."""
        icon = self._icon
        if os.name != "nt" or icon is None or not self._running:
            return None
        hwnd = getattr(icon, "_hwnd", None)
        if not hwnd:
            return None
        try:
            class _GUID(ctypes.Structure):
                _fields_ = [
                    ("Data1", ctypes.c_ulong),
                    ("Data2", ctypes.c_ushort),
                    ("Data3", ctypes.c_ushort),
                    ("Data4", ctypes.c_ubyte * 8),
                ]

            class _NOTIFYICONIDENTIFIER(ctypes.Structure):
                _fields_ = [
                    ("cbSize", ctypes.c_ulong),
                    ("hWnd", ctypes.c_void_p),
                    ("uID", ctypes.c_ulong),
                    ("guidItem", _GUID),
                ]

            class _RECT(ctypes.Structure):
                _fields_ = [
                    ("left", ctypes.c_long),
                    ("top", ctypes.c_long),
                    ("right", ctypes.c_long),
                    ("bottom", ctypes.c_long),
                ]

            nii = _NOTIFYICONIDENTIFIER()
            nii.cbSize = ctypes.sizeof(_NOTIFYICONIDENTIFIER)
            nii.hWnd = hwnd
            nii.uID = id(icon) & 0xFFFFFFFF

            shell32 = ctypes.windll.shell32
            shell32.Shell_NotifyIconGetRect.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            shell32.Shell_NotifyIconGetRect.restype = ctypes.c_long
            rect = _RECT()
            hr = shell32.Shell_NotifyIconGetRect(ctypes.byref(nii), ctypes.byref(rect))
            if hr == 0 and rect.right > rect.left and rect.bottom > rect.top:
                return (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))
        except Exception:
            pass
        return None

    def stop(self) -> None:
        self._running = False
        icon = self._icon
        if icon is not None:
            try:
                icon.stop()
            except Exception:
                pass
            self._icon = None
