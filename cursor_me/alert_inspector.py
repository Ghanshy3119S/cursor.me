"""Quick frameless #000 Alert Inspector popup (`Alt+I` or overview `last alert` button)."""

from __future__ import annotations

import threading
import time
import traceback
from pathlib import Path
from typing import Callable

from .config import BUNDLE_DIR, LOGS_DIR


def _log_err(exc: BaseException) -> None:
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        with (LOGS_DIR / "runtime_errors.log").open("a", encoding="utf-8") as f:
            f.write(f"\n[AlertInspector]\n{''.join(traceback.format_exception(exc))}\n")
    except OSError:
        pass


class AlertInspector:
    """Shows the latest alert + what cursor.me did automatically, right beside your cursor."""

    def __init__(
        self,
        get_latest: Callable[[], dict],
        on_action: Callable[[str], None],
    ) -> None:
        self._get_latest = get_latest
        self._on_action = on_action
        self._open = False
        self._lock = threading.Lock()

    def toggle(self) -> None:
        with self._lock:
            if self._open:
                return
            self._open = True
        threading.Thread(target=self._run, daemon=True, name="cursor-me-inspector").start()

    def _run(self) -> None:
        try:
            import ctypes
            import tkinter as tk

            data = self._get_latest() or {}
            root = tk.Tk()
            root.title("cursor.me alert")
            root.overrideredirect(True)
            root.attributes("-topmost", True)
            root.configure(bg="#000000")
            ico = BUNDLE_DIR / "web_ui" / "cursor_me.ico"
            if ico.exists():
                try:
                    root.iconbitmap(str(ico))
                except Exception:
                    pass

            class _PT(ctypes.Structure):
                _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

            pt = _PT()
            cx, cy = 500, 300
            if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
                cx, cy = int(pt.x), int(pt.y)

            try:
                sc = max(1.0, min(2.0, root.winfo_fpixels("1i") / 96.0))
            except Exception:
                sc = 1.0
            w, h = int(round(410 * sc)), int(round(205 * sc))
            sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
            px = max(12, min(sw - w - 12, cx + 16))
            py = max(12, min(sh - h - 12, cy + 16))
            root.geometry(f"{w}x{h}+{px}+{py}")

            sev = str(data.get("severity") or "OK").upper()
            accent = "#fb7185" if sev in ("HIGH", "CRITICAL") else "#f5c518" if sev in ("MEDIUM", "LOW") else "#34d399"
            outer = tk.Frame(root, bg="#000000", highlightbackground=accent, highlightthickness=1)
            outer.pack(fill="both", expand=True)

            hdr = tk.Frame(outer, bg="#08080c", padx=12, pady=6)
            hdr.pack(fill="x")
            tk.Label(hdr, text=f"cursor.me // {sev.lower()} alert", bg="#08080c", fg=accent, font=("Consolas", 9, "bold")).pack(side="left")
            ts_val = float(data.get("ts") or 0)
            ts_str = time.strftime("%H:%M:%S", time.localtime(ts_val)) if ts_val else "--:--:--"
            tk.Label(hdr, text=f"{ts_str}  ·  esc", bg="#08080c", fg="#71717a", font=("Consolas", 8)).pack(side="right")

            body = tk.Frame(outer, bg="#000000", padx=12, pady=10)
            body.pack(fill="both", expand=True)
            title = str(data.get("title") or "all quiet — no recent alerts")
            detail = str(data.get("details") or "your network and downloads look clean right now.")
            auto_note = str(data.get("auto_note") or "no automatic system change needed")

            tk.Label(body, text=title, bg="#000000", fg="#f8fafc", font=("Consolas", 10, "bold"), anchor="w", justify="left", wraplength=w - 30).pack(fill="x")
            tk.Label(body, text=detail, bg="#000000", fg="#a1a1aa", font=("Consolas", 9), anchor="w", justify="left", wraplength=w - 30).pack(fill="x", pady=(5, 8))
            tk.Label(body, text=f"auto-solve: {auto_note}", bg="#0c1018", fg="#34d399" if "auto-solved" in auto_note or "blocked" in auto_note else "#93c5fd", font=("Consolas", 9), anchor="w", justify="left", padx=8, pady=5, wraplength=w - 44).pack(fill="x")

            def _close() -> None:
                try:
                    root.destroy()
                except Exception:
                    pass

            def _run_act(act: str) -> None:
                _close()
                threading.Thread(target=self._on_action, args=(act,), daemon=True).start()

            btns = tk.Frame(outer, bg="#08080c", padx=10, pady=7)
            btns.pack(fill="x")
            for lbl, act, col in (
                ("lockdown", "toggle_lockdown", "#fb7185"),
                ("clear alerts", "heal", "#34d399"),
                ("undo blocks", "clear_autoblocks", "#f5c518"),
                ("dashboard", "open_ui", "#e4e4e7"),
            ):
                tk.Button(
                    btns, text=lbl, command=lambda a=act: _run_act(a),
                    bg="#14161e", fg=col, activebackground="#1e222e", activeforeground=col,
                    relief="flat", bd=0, padx=8, pady=3, font=("Consolas", 8, "bold"), cursor="hand2",
                ).pack(side="left", padx=(0, 6))
            tk.Button(
                btns, text="close", command=_close,
                bg="#14161e", fg="#71717a", relief="flat", bd=0, padx=8, pady=3, font=("Consolas", 8), cursor="hand2",
            ).pack(side="right")

            root.bind("<Escape>", lambda _e: _close())
            root.lift()
            root.focus_force()
            root.mainloop()
        except Exception as exc:
            _log_err(exc)
        finally:
            with self._lock:
                self._open = False
