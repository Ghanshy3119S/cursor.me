"""Lightweight Win32 idle detector for cursor.me's active-when-used power engine."""

from __future__ import annotations

import ctypes
import os

MODE_ACTIVE = "active"  # recent input (< 12s)
MODE_QUIET = "quiet"    # idle 12s..59s (reading / watching)
MODE_SLEEP = "sleep"    # idle >= 60s (AFK / movie)


def get_idle_seconds() -> float:
    """Return seconds since the last keyboard or mouse input (~0.0001ms Win32 call)."""
    if os.name != "nt":
        return 0.0
    try:
        class _LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            return 0.0
        now_ms = int(ctypes.windll.kernel32.GetTickCount()) & 0xFFFFFFFF
        delta_ms = (now_ms - int(lii.dwTime)) & 0xFFFFFFFF
        return max(0.0, delta_ms / 1000.0)
    except Exception:
        return 0.0


def get_power_mode(idle_s: float | None = None) -> str:
    """Map user idle time to active / quiet / sleep."""
    s = get_idle_seconds() if idle_s is None else float(idle_s)
    if s < 12.0:
        return MODE_ACTIVE
    if s < 60.0:
        return MODE_QUIET
    return MODE_SLEEP
