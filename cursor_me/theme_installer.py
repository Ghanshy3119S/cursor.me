"""Safe auto-install & reversible backup/restore for the bundled MacOS Pack cursor theme.

Credits:
- Bundled 17 standard cursor files based on artwork by jimmyxd2 (ko-fi.com/jimmyxd2),
  antiden (vk.com/antiden), and mac-cursors.netlify.app (not affiliated with Apple).
- Does NOT install Windhawk or inject into running processes.
- Always saves the user's previous HKCU\\Control Panel\\Cursors scheme once before applying
  so restore/uninstall brings back their exact prior cursor theme cleanly.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import sys
from pathlib import Path

from .config import BUNDLE_DIR, DATA_DIR

if os.name == "nt":
    import winreg

CURSOR_THEME_CREDIT = (
    "MacOS Pack cursor artwork by jimmyxd2 (ko-fi.com/jimmyxd2), "
    "antiden (vk.com/antiden), and mac-cursors.netlify.app. Not affiliated with Apple."
)

THEME_BACKUP_FILE = DATA_DIR / "previous_cursors.json"
THEME_SCHEME_NAME = "MacOS Pack (cursor.me)"

# Exact 17 standard slots matching upstream install.inf
THEME_SLOTS: tuple[tuple[str, str], ...] = (
    ("Arrow",       "default.cur"),
    ("Help",        "help.cur"),
    ("AppStarting", "progress.ani"),
    ("Wait",        "wait.ani"),
    ("Crosshair",   "crosshair.cur"),
    ("IBeam",       "text.cur"),
    ("NWPen",       "pen.cur"),
    ("No",          "not-allowed.cur"),
    ("SizeNS",      "ns-resize.cur"),
    ("SizeWE",      "ew-resize.cur"),
    ("SizeNWSE",    "nwse-resize.cur"),
    ("SizeNESW",    "nesw-resize.cur"),
    ("SizeAll",     "move.cur"),
    ("UpArrow",     "up-arrow.cur"),
    ("Hand",        "pointer.cur"),
    ("Pin",         "location.cur"),
    ("Person",      "person.cur"),
)


def _find_bundled_theme_dir() -> Path | None:
    """Locate the 17 MacOS Pack cursor files across installed, single-file, and dev modes."""
    candidates = [
        BUNDLE_DIR / "assets" / "macos_cursors",
        Path(sys.executable).resolve().parent / "themes" / "MacOS-Pack",
        Path(__file__).resolve().parent.parent / "assets" / "macos_cursors",
    ]
    if hasattr(sys, "_MEIPASS"):
        meipass = Path(getattr(sys, "_MEIPASS"))
        candidates.insert(0, meipass / "assets" / "macos_cursors")
    for p in candidates:
        if (p / "default.cur").is_file() and (p / "pointer.cur").is_file():
            return p
    return None


def _backup_current_scheme_once() -> None:
    """Persist the user's original cursor registry entries before the first theme apply."""
    if os.name != "nt" or THEME_BACKUP_FILE.exists():
        return
    saved: dict[str, str] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Cursors") as k:
            try:
                saved[""] = str(winreg.QueryValueEx(k, "")[0] or "")
            except OSError:
                saved[""] = ""
            for slot, _ in THEME_SLOTS:
                try:
                    saved[slot] = str(winreg.QueryValueEx(k, slot)[0] or "")
                except OSError:
                    saved[slot] = ""
        THEME_BACKUP_FILE.parent.mkdir(parents=True, exist_ok=True)
        THEME_BACKUP_FILE.write_text(json.dumps(saved, indent=2), encoding="utf-8")
    except Exception:
        pass


def _broadcast_cursor_refresh() -> None:
    if os.name != "nt":
        return
    try:
        # SPI_SETCURSORS (0x0057) with SPIF_UPDATEINIFILE | SPIF_SENDCHANGE
        ctypes.windll.user32.SystemParametersInfoW(0x0057, 0, None, 0x01 | 0x02)
    except Exception:
        pass


def install_macos_cursor_theme(source_dir: Path | None = None) -> tuple[bool, str]:
    """Copy the 17 MacOS Pack cursors to %LOCALAPPDATA%\\cursor.me\\themes and apply immediately."""
    if os.name != "nt":
        return False, "windows only"
    src = source_dir or _find_bundled_theme_dir()
    if src is None or not (src / "default.cur").is_file():
        return False, "bundled MacOS Pack cursor files not found"

    dest_dir = DATA_DIR / "themes" / "MacOS-Pack"
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        for _, fname in THEME_SLOTS:
            sf = src / fname
            if sf.is_file():
                shutil.copy2(sf, dest_dir / fname)
    except OSError as exc:
        return False, f"failed copying cursor theme: {exc}"

    _backup_current_scheme_once()
    try:
        scheme_parts: list[str] = []
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Cursors", 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, THEME_SCHEME_NAME)
            for slot, fname in THEME_SLOTS:
                fpath = str(dest_dir / fname)
                if Path(fpath).is_file():
                    winreg.SetValueEx(k, slot, 0, winreg.REG_EXPAND_SZ, fpath)
                    scheme_parts.append(fpath)
                else:
                    scheme_parts.append("")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Cursors\Schemes") as sk:
            winreg.SetValueEx(sk, THEME_SCHEME_NAME, 0, winreg.REG_EXPAND_SZ, ",".join(scheme_parts))
    except OSError as exc:
        return False, f"failed writing cursor registry scheme: {exc}"

    _broadcast_cursor_refresh()
    return True, "MacOS Pack cursor theme installed (credits: jimmyxd2, antiden, mac-cursors.netlify.app)"


def restore_previous_cursor_theme() -> tuple[bool, str]:
    """Restore the user's backed-up cursor scheme cleanly (or Windows Default if none)."""
    if os.name != "nt":
        return False, "windows only"
    try:
        if THEME_BACKUP_FILE.exists():
            saved = json.loads(THEME_BACKUP_FILE.read_text(encoding="utf-8"))
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Cursors", 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, str(saved.get("", "")))
                for slot, _ in THEME_SLOTS:
                    val = str(saved.get(slot, ""))
                    winreg.SetValueEx(k, slot, 0, winreg.REG_EXPAND_SZ, val)
            _broadcast_cursor_refresh()
            return True, "restored your previous cursor theme"
        _broadcast_cursor_refresh()
        return True, "refreshed default windows cursors"
    except Exception as exc:
        return False, f"restore failed: {exc}"
