"""Quick `Hold Shortcut + Scroll Wheel` RAM-only Clipboard Vault cycler with auto-paste.

Supported triggers (selectable in `config` — `Ctrl+Scroll` zoom is never touched):
- `alt`       : Hold Alt + Scroll Wheel (recommended: zero conflict with drag-select!)
- `lmb`       : Hold Left-Click + Scroll Wheel
- `rmb`       : Hold Right-Click + Scroll Wheel (suppresses stray context menu when cycling)
- `shift_alt` : Hold Shift+Alt + Scroll Wheel

Feel:
- Instant 0ms cursor whisper shows `1/6 · github.com` as you flick the wheel.
- Release the trigger to copy — and optionally auto-paste (`Ctrl+V`) right where your cursor is!
- Cancel anytime with Right-Click (or Left-Click when trigger is `rmb`) or `Esc`.
"""

from __future__ import annotations

import ctypes
import os
import queue
import threading
import time
from typing import Callable

from .clipboard_vault import ClipEntry, ClipboardVault, _send_ctrl_v_to_hwnd, check_paste_target_allowed
from .cursor_whisper import GLYPH_OK, GLYPH_SCAN, GLYPH_TOR, GLYPH_WARN
from .link_tools import set_clipboard_text

VALID_WHEEL_TRIGGERS = ("lmb", "alt", "rmb", "shift_alt")

WHEEL_TRIGGER_LABELS: dict[str, str] = {
    "lmb": "left-click + scroll",
    "alt": "alt + scroll",
    "rmb": "right-click + scroll",
    "shift_alt": "shift+alt + scroll",
}


def format_wheel_preview(index: int, total: int, entry: ClipEntry) -> tuple[str, str]:
    """Return crisp <=32-char (text, glyph) label for the cursor wheel HUD."""
    prefix = f"{index + 1}/{max(1, total)} · "
    budget = max(8, 32 - len(prefix))
    body = (entry.preview or entry.text).replace("\r", " ").replace("\n", " ").strip()
    if len(body) > budget:
        body = body[: budget - 1] + "…"
    glyph = (
        GLYPH_TOR if ("onion" in body.lower() and entry.kind == "threat")
        else GLYPH_WARN if entry.kind == "threat"
        else GLYPH_SCAN if entry.kind in ("ip", "error")
        else GLYPH_OK
    )
    return f"{prefix}{body}", glyph


class WheelClipSession:
    """Pure state machine for cycling/committing/cancelling vault items (unit-testable)."""

    def __init__(self) -> None:
        self.active = False
        self.items: list[ClipEntry] = []
        self.index = 0

    def step(self, delta: int, items: list[ClipEntry]) -> tuple[str, str] | None:
        if not items:
            return None
        if not self.active:
            self.active = True
            self.items = list(items)
            self.index = 0 if delta >= 0 else len(self.items) - 1
        else:
            step_dir = 1 if delta > 0 else -1
            self.index = (self.index + step_dir) % len(self.items)
        return format_wheel_preview(self.index, len(self.items), self.items[self.index])

    def commit(self) -> ClipEntry | None:
        if not self.active or not self.items:
            self.reset()
            return None
        chosen = self.items[self.index]
        self.reset()
        return chosen

    def reset(self) -> None:
        self.active = False
        self.items = []
        self.index = 0


def _is_trigger_held(trigger: str, lmb: bool, rmb: bool, ctrl: bool, alt: bool, shift: bool) -> bool:
    """Pure helper checking whether the chosen shortcut chord is currently held cleanly."""
    if ctrl:
        return False  # Never steal Ctrl+Scroll zoom!
    t = trigger if trigger in VALID_WHEEL_TRIGGERS else "lmb"
    if t == "alt":
        return alt and not shift and not lmb and not rmb
    if t == "shift_alt":
        return alt and shift and not lmb and not rmb
    if t == "rmb":
        return rmb and not alt and not lmb
    return lmb and not alt and not rmb


class WheelClipboardCycler:
    """Lightweight WH_MOUSE_LL listener supporting configurable wheel shortcuts + auto-paste."""

    def __init__(
        self,
        vault: ClipboardVault,
        is_enabled: Callable[[], bool],
        get_trigger: Callable[[], str],
        get_autopaste: Callable[[], bool],
        on_preview: Callable[[str, str, float], None],
        on_internal_copy: Callable[[], None],
        on_handled_release: Callable[[], None],
        uia_edit_check: Callable[[], str] | None = None,
    ) -> None:
        self._vault = vault
        self._is_enabled = is_enabled
        self._get_trigger = get_trigger
        self._get_autopaste = get_autopaste
        self._on_preview = on_preview
        self._on_internal_copy = on_internal_copy
        self._on_handled_release = on_handled_release
        self._uia_edit_check = uia_edit_check
        self._events: queue.SimpleQueue[tuple[str, int]] = queue.SimpleQueue()
        self._session = WheelClipSession()
        self._running = False
        self._hook_thread: threading.Thread | None = None
        self._worker_thread: threading.Thread | None = None
        self._hook_tid = 0
        self._lmb_down = False
        self._rmb_down = False
        self._btn_down_ts = 0.0
        self._cycling = False
        self._cycle_trigger = "lmb"

    def start(self) -> bool:
        if os.name != "nt" or self._running:
            return self._running
        self._running = True
        self._worker_thread = threading.Thread(target=self._worker_loop, daemon=True, name="cursor-me-wheel-worker")
        self._hook_thread = threading.Thread(target=self._hook_loop, daemon=True, name="cursor-me-wheel-hook")
        self._worker_thread.start()
        self._hook_thread.start()
        return True

    def stop(self) -> None:
        self._running = False
        self._cycling = False
        if os.name == "nt" and self._hook_tid:
            try:
                ctypes.windll.user32.PostThreadMessageW(self._hook_tid, 0x0012, 0, 0)  # WM_QUIT
            except Exception:
                pass
        self._events.put(("quit", 0))

    def _poll_trigger_still_down(self) -> bool:
        if os.name != "nt":
            return False
        u = ctypes.windll.user32
        t = self._cycle_trigger
        if t == "alt":
            return bool(u.GetAsyncKeyState(0x12) & 0x8000)
        if t == "shift_alt":
            return bool(u.GetAsyncKeyState(0x12) & 0x8000) and bool(u.GetAsyncKeyState(0x10) & 0x8000)
        if t == "rmb":
            return bool(u.GetAsyncKeyState(0x02) & 0x8000)
        return bool(u.GetAsyncKeyState(0x01) & 0x8000)

    def _worker_loop(self) -> None:
        while self._running:
            timeout_s = 0.025 if self._cycling else 0.18
            try:
                kind, val = self._events.get(timeout=timeout_s)
            except queue.Empty:
                if self._cycling and os.name == "nt":
                    u = ctypes.windll.user32
                    # Esc cancels immediately for every trigger
                    if u.GetAsyncKeyState(0x1B) & 0x8000:
                        self._cycling = False
                        self._on_handled_release()
                        self._session.reset()
                        self._on_preview("cancelled", GLYPH_OK, 1.0)
                    elif not self._poll_trigger_still_down():
                        # Releases key triggers (`alt`, `shift_alt`) immediately + anti-stuck watchdog!
                        self._cycling = False
                        self._lmb_down = False
                        self._rmb_down = False
                        self._on_handled_release()
                        chosen = self._session.commit()
                        if chosen is not None:
                            self._commit_entry(chosen)
                continue
            if kind == "quit":
                return
            if kind == "step":
                items = self._vault.list_items()
                res = self._session.step(val, items)
                if res is not None:
                    self._on_preview(res[0], res[1], 2.5)
            elif kind == "commit":
                self._on_handled_release()
                chosen = self._session.commit()
                if chosen is not None:
                    self._commit_entry(chosen)
            elif kind == "cancel":
                self._on_handled_release()
                self._session.reset()
                self._on_preview("cancelled", GLYPH_OK, 1.0)

    def _commit_entry(self, entry: ClipEntry) -> None:
        self._on_internal_copy()
        if not set_clipboard_text(entry.text):
            return
        if self._get_autopaste():
            # Let Windows finish releasing Alt/Shift/mouse button so focus & Ctrl+V check cleanly!
            time.sleep(0.04)
            allowed, reason = check_paste_target_allowed(0, uia_check=self._uia_edit_check)
            if allowed:
                pasted = _send_ctrl_v_to_hwnd(0)
                msg = f"{'pasted' if pasted else 'copied'} · {entry.preview}"
            else:
                msg = f"copied · {'password skip' if reason == 'password skip' else 'click text box'}"
        else:
            msg = f"copied · {entry.preview}"
        self._on_preview(msg[:32], GLYPH_OK, 1.8)

    def _hook_loop(self) -> None:
        if os.name != "nt":
            return
        u = ctypes.windll.user32
        k = ctypes.windll.kernel32
        VP = ctypes.c_void_p
        WH_MOUSE_LL = 14
        WM_LBUTTONDOWN = 0x0201
        WM_LBUTTONUP = 0x0202
        WM_RBUTTONDOWN = 0x0204
        WM_RBUTTONUP = 0x0205
        WM_MOUSEWHEEL = 0x020A
        VK_LBUTTON, VK_RBUTTON = 0x01, 0x02
        VK_SHIFT, VK_CONTROL, VK_MENU = 0x10, 0x11, 0x12

        class _PT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        class _MSLL(ctypes.Structure):
            _fields_ = [
                ("pt", _PT), ("mouseData", ctypes.c_ulong), ("flags", ctypes.c_ulong),
                ("time", ctypes.c_ulong), ("dwExtraInfo", ctypes.c_size_t),
            ]

        class _MSG(ctypes.Structure):
            _fields_ = [
                ("hwnd", VP), ("message", ctypes.c_uint), ("wParam", ctypes.c_size_t),
                ("lParam", ctypes.c_ssize_t), ("time", ctypes.c_ulong), ("pt", _PT),
            ]

        HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, ctypes.c_size_t, ctypes.c_ssize_t)
        u.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, VP, ctypes.c_ulong]
        u.SetWindowsHookExW.restype = VP
        u.CallNextHookEx.argtypes = [VP, ctypes.c_int, ctypes.c_size_t, ctypes.c_ssize_t]
        u.CallNextHookEx.restype = ctypes.c_ssize_t
        u.UnhookWindowsHookEx.argtypes = [VP]
        u.GetAsyncKeyState.argtypes = [ctypes.c_int]
        u.GetAsyncKeyState.restype = ctypes.c_short
        k.GetCurrentThreadId.restype = ctypes.c_ulong

        self._hook_tid = int(k.GetCurrentThreadId())
        hhook_ref = {"h": None}

        def _proc(n_code: int, w_param: int, l_param: int) -> int:
            if n_code >= 0 and self._running:
                try:
                    if w_param == WM_LBUTTONDOWN:
                        self._lmb_down = True
                        self._btn_down_ts = time.monotonic()
                        if self._cycling and self._cycle_trigger == "rmb":
                            self._cycling = False
                            self._events.put(("cancel", 0))
                            return 1
                    elif w_param == WM_LBUTTONUP:
                        self._lmb_down = False
                        if self._cycling and self._cycle_trigger == "lmb":
                            self._cycling = False
                            self._events.put(("commit", 0))
                    elif w_param == WM_RBUTTONDOWN:
                        self._rmb_down = True
                        self._btn_down_ts = time.monotonic()
                        if self._cycling and self._cycle_trigger != "rmb":
                            self._cycling = False
                            self._events.put(("cancel", 0))
                            return 1
                    elif w_param == WM_RBUTTONUP:
                        self._rmb_down = False
                        if self._cycling and self._cycle_trigger == "rmb":
                            self._cycling = False
                            self._events.put(("commit", 0))
                            return 1  # suppress stray context menu after RMB+Scroll commit!
                    elif w_param == WM_MOUSEWHEEL:
                        if self._is_enabled() and self._vault.count > 0:
                            trig = self._cycle_trigger if self._cycling else str(self._get_trigger() or "lmb").lower()
                            lmb = self._lmb_down and bool(u.GetAsyncKeyState(VK_LBUTTON) & 0x8000)
                            rmb = self._rmb_down and bool(u.GetAsyncKeyState(VK_RBUTTON) & 0x8000)
                            ctrl = bool(u.GetAsyncKeyState(VK_CONTROL) & 0x8000)
                            alt = bool(u.GetAsyncKeyState(VK_MENU) & 0x8000)
                            shift = bool(u.GetAsyncKeyState(VK_SHIFT) & 0x8000)
                            held_ok = _is_trigger_held(trig, lmb, rmb, ctrl, alt, shift)
                            if trig in ("lmb", "rmb") and held_ok and not self._cycling:
                                held_ok = (time.monotonic() - self._btn_down_ts) >= 0.08
                            if held_ok:
                                ms = ctypes.cast(l_param, ctypes.POINTER(_MSLL)).contents
                                signed_delta = ctypes.c_short((ms.mouseData >> 16) & 0xFFFF).value
                                if signed_delta != 0:
                                    self._cycling = True
                                    self._cycle_trigger = trig
                                    self._events.put(("step", 1 if signed_delta < 0 else -1))
                                    return 1
                except Exception:
                    pass
            return u.CallNextHookEx(hhook_ref["h"], n_code, w_param, l_param)

        cb = HOOKPROC(_proc)
        hhook = u.SetWindowsHookExW(WH_MOUSE_LL, cb, None, 0)
        if not hhook:
            return
        hhook_ref["h"] = hhook
        try:
            msg = _MSG()
            while self._running and u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                u.TranslateMessage(ctypes.byref(msg))
                u.DispatchMessageW(ctypes.byref(msg))
        finally:
            try:
                u.UnhookWindowsHookEx(hhook)
            except Exception:
                pass
            self._hook_tid = 0
