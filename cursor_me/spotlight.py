"""Pure-black monospace Spotlight mini launcher (`Ctrl+Alt+Space`) for cursor.me."""

from __future__ import annotations

import threading
import traceback
from pathlib import Path
from typing import Callable

from .config import BUNDLE_DIR, LOGS_DIR

COMMANDS: list[tuple[str, str, str]] = [
    ("scan",    "scan wi-fi subnet for devices",             "crawl"),
    ("lock",    "toggle firewall lockdown (ports + tor)",    "toggle_lockdown"),
    ("ads",     "one-click ad & tracker shield",             "one_click_adblock"),
    ("adult",   "toggle adult / porn site ban",              "toggle_adult_ban"),
    ("flush",   "flush windows dns cache",                   "flush_dns"),
    ("clean",   "clean trackers & scan clipboard link",      "clean_clipboard"),
    ("clip",    "open clipboard vault & paste suggestions",  "open_clipboard"),
    ("heal",    "clear open alerts",                         "heal"),
    ("attack",    "trigger simulated fake attack link",        "sim_attack_link"),
    ("simloop",   "toggle random 5-15s attack drill loop",     "toggle_sim_loop"),
    ("why",       "inspect latest alert & auto-solve action",  "inspect_last_alert"),
    ("autosolve", "toggle automatic threat prevention",        "toggle_auto_solve"),
    ("unblock",   "undo all auto-blocked phishing domains",    "clear_autoblocks"),
    ("guide",     "replay first-time quick guide",             "open_guide"),
    ("cursor",    "toggle 04 comet cursor on/off",             "toggle_cursor_glow"),
    ("chip",    "popup style: 02 smoked glass chip",         "ws:chip"),
    ("rail",    "popup style: 01 razor rail",                "ws:rail"),
    ("chain",   "popup style: 03 thought chain",             "ws:chain"),
    ("term",    "popup style: 04 terminal tag",              "ws:term"),
    ("capsule", "popup style: 05 verdict capsule",           "ws:capsule"),
    ("eco",     "cursor fps: 20 fps eco",                    "fps:20"),
    ("std",     "cursor fps: 30 fps standard",               "fps:30"),
    ("pro",     "cursor fps: 60 fps ultra-smooth",           "fps:60"),
    ("ui",      "open cursor.me dashboard",                 "open_ui"),
    ("quit",    "quit & restore stock cursor",               "quit"),
]


def _log_palette_err(exc: BaseException) -> None:
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        with (LOGS_DIR / "runtime_errors.log").open("a", encoding="utf-8") as f:
            f.write(f"\n[Spotlight]\n{''.join(traceback.format_exception(exc))}\n")
    except OSError:
        pass


class SpotlightLauncher:
    """Zero-idle-cost on-demand frameless #000 command bar."""

    def __init__(self, on_command: Callable[[str], None]) -> None:
        self._on_command = on_command
        self._open = False
        self._lock = threading.Lock()

    def toggle(self) -> None:
        with self._lock:
            if self._open:
                return
            self._open = True
        threading.Thread(target=self._run_window, daemon=True, name="cursor-me-spotlight").start()

    def _run_window(self) -> None:
        try:
            import tkinter as tk

            root = tk.Tk()
            root.title("cursor.me palette")
            root.overrideredirect(True)
            root.attributes("-topmost", True)
            root.configure(bg="#000000")
            ico = BUNDLE_DIR / "web_ui" / "cursor_me.ico"
            if ico.exists():
                try:
                    root.iconbitmap(str(ico))
                except Exception:
                    pass

            try:
                scale = max(1.0, min(2.0, root.winfo_fpixels("1i") / 96.0))
            except Exception:
                scale = 1.0
            w = int(round(460 * scale))
            h = int(round(300 * scale))
            sw = root.winfo_screenwidth()
            sh = root.winfo_screenheight()
            root.geometry(f"{w}x{h}+{(sw - w) // 2}+{int(sh * 0.22)}")

            outer = tk.Frame(root, bg="#000000", highlightbackground="#3f3f46", highlightthickness=1)
            outer.pack(fill="both", expand=True)

            hdr = tk.Frame(outer, bg="#08080b", padx=12, pady=6)
            hdr.pack(fill="x")
            tk.Label(hdr, text="cursor.me // command palette", bg="#08080b", fg="#71717a", font=("Consolas", 9)).pack(side="left")
            tk.Label(hdr, text="esc", bg="#08080b", fg="#52525b", font=("Consolas", 9)).pack(side="right")

            top = tk.Frame(outer, bg="#000000", padx=12, pady=10)
            top.pack(fill="x")
            tk.Label(top, text=">", bg="#000000", fg="#fb7185", font=("Consolas", 13, "bold")).pack(side="left", padx=(0, 8))
            var = tk.StringVar()
            entry = tk.Entry(
                top,
                textvariable=var,
                bg="#000000",
                fg="#f5f5f5",
                insertbackground="#fb7185",
                relief="flat",
                font=("Consolas", 12, "bold"),
            )
            entry.pack(side="left", fill="x", expand=True)

            tk.Frame(outer, bg="#1f1f27", height=1).pack(fill="x")

            listbox = tk.Listbox(
                outer,
                bg="#000000",
                fg="#d4d4d8",
                selectbackground="#181922",
                selectforeground="#34d399",
                activestyle="none",
                relief="flat",
                highlightthickness=0,
                font=("Consolas", 10),
                bd=0,
                exportselection=False,
            )
            listbox.pack(fill="both", expand=True, padx=10, pady=6)

            foot = tk.Frame(outer, bg="#08080b", padx=12, pady=4)
            foot.pack(fill="x")
            tk.Label(foot, text="up/down navigate  ·  enter run  ·  esc close", bg="#08080b", fg="#52525b", font=("Consolas", 8)).pack(side="left")

            filtered: list[tuple[str, str, str]] = []

            def _refresh(*_args) -> None:
                q = var.get().strip().lower()
                filtered.clear()
                listbox.delete(0, "end")
                for item in COMMANDS:
                    if not q or q in item[0] or q in item[1]:
                        filtered.append(item)
                        listbox.insert("end", f"  {item[0]:<8}  {item[1]}")
                if filtered:
                    listbox.selection_set(0)

            def _close() -> None:
                try:
                    root.destroy()
                except Exception:
                    pass

            def _exec(_event=None) -> None:
                if not filtered:
                    _close()
                    return
                sel = listbox.curselection()
                idx = int(sel[0]) if sel else 0
                action = filtered[idx][2]
                _close()
                threading.Thread(target=self._on_command, args=(action,), daemon=True).start()

            def _move(delta: int) -> str:
                if not filtered:
                    return "break"
                sel = listbox.curselection()
                idx = int(sel[0]) if sel else 0
                nxt = max(0, min(len(filtered) - 1, idx + delta))
                listbox.selection_clear(0, "end")
                listbox.selection_set(nxt)
                listbox.see(nxt)
                return "break"

            var.trace_add("write", _refresh)
            _refresh()

            entry.bind("<Return>", _exec)
            listbox.bind("<Double-Button-1>", _exec)
            listbox.bind("<Return>", _exec)
            entry.bind("<Escape>", lambda _e: _close())
            listbox.bind("<Escape>", lambda _e: _close())
            entry.bind("<Down>", lambda _e: _move(1))
            entry.bind("<Up>", lambda _e: _move(-1))

            # Slight grace period before enabling focus-out auto-dismiss so it never flickers shut on open
            armed = {"ok": False}
            root.after(450, lambda: armed.__setitem__("ok", True))

            def _on_focus_out(_e) -> None:
                if armed["ok"]:
                    root.after(140, lambda: _close() if root.winfo_exists() and root.focus_get() is None else None)

            root.bind("<FocusOut>", _on_focus_out)
            root.lift()
            root.focus_force()
            entry.focus_force()
            root.mainloop()
        except Exception as exc:
            _log_palette_err(exc)
        finally:
            with self._lock:
                self._open = False
