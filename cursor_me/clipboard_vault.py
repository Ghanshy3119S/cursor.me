"""RAM-only Smart Clipboard History Vault & frameless popup dialog (`Ctrl+Alt+V`).

Privacy & safety:
- Strictly RAM-only (never written to disk, wiped on quit).
- Automatically refuses secrets, API keys, private keys, and password strings.
- Distinguishes links, threats, emails, IPs, hashes, code, JSON, errors, files, and text.
- Supports live search, category filters, pinning, clean-URL paste, and direct Ctrl+V paste
  back into the window you were just using.
"""

from __future__ import annotations

import ctypes
import os
import threading
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .config import BUNDLE_DIR, LOGS_DIR
from .link_tools import clean_tracking_url, set_clipboard_text
from .selection_watch import classify_selection_detailed

_KIND_BADGE: dict[str, tuple[str, str]] = {
    "threat": ("WARN", "#fb7185"),
    "link":   ("LINK", "#34d399"),
    "ip":     ("IP",   "#93c5fd"),
    "email":  ("MAIL", "#93c5fd"),
    "hash":   ("HASH", "#c4b5fd"),
    "error":  ("ERR",  "#f5c518"),
    "json":   ("JSON", "#f5c518"),
    "code":   ("CODE", "#f5c518"),
    "file":   ("FILE", "#a1a1aa"),
    "text":   ("TEXT", "#d4d4d8"),
}

_CAT_MAP: dict[str, set[str] | None] = {
    "all":    None,
    "links":  {"link", "threat", "ip", "email"},
    "code":   {"code", "json", "error", "hash", "file"},
    "text":   {"text"},
    "pinned": None,
}


def _log_err(exc: BaseException) -> None:
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        with (LOGS_DIR / "runtime_errors.log").open("a", encoding="utf-8") as f:
            f.write(f"\n[ClipboardVault]\n{''.join(traceback.format_exception(exc))}\n")
    except OSError:
        pass


def _make_preview(text: str, max_len: int = 58) -> str:
    collapsed = " ".join((text or "").replace("\r", " ").replace("\n", " ").split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 1] + "…"


def _fmt_age(ts: float, now: float | None = None) -> str:
    diff = max(0, int((now if now is not None else time.time()) - ts))
    if diff < 5:
        return "now"
    if diff < 60:
        return f"{diff}s"
    if diff < 3600:
        return f"{diff // 60}m"
    return f"{diff // 3600}h"


@dataclass
class ClipEntry:
    id: str
    text: str
    kind: str
    ts: float
    pinned: bool = False
    cleaned_count: int = 0
    preview: str = ""


class ClipboardVault:
    """Thread-safe RAM-only clipboard history refusing secrets/passwords."""

    def __init__(self, max_items: int = 40, max_chars: int = 4000) -> None:
        self._lock = threading.Lock()
        self._max_items = max(5, int(max_items))
        self._max_chars = max(256, int(max_chars))
        self._seq = 0
        self._items: list[ClipEntry] = []

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._items)

    def record(self, text: str, cleaned_count: int = 0) -> ClipEntry | None:
        raw = (text or "").strip("\r\n")
        if not raw.strip() or len(raw) > self._max_chars:
            return None
        info = classify_selection_detailed(raw)
        if info is not None and info.kind == "secret":
            return None  # NEVER store API keys / private keys / passwords!
        kind = info.kind if info is not None else "text"
        now = time.time()
        with self._lock:
            for i, existing in enumerate(self._items):
                if existing.text == raw:
                    existing.ts = now
                    existing.kind = kind
                    if cleaned_count > 0:
                        existing.cleaned_count = max(existing.cleaned_count, int(cleaned_count))
                    self._items.pop(i)
                    self._items.insert(0, existing)
                    return existing
            self._seq += 1
            entry = ClipEntry(
                id=str(self._seq),
                text=raw,
                kind=kind,
                ts=now,
                pinned=False,
                cleaned_count=max(0, int(cleaned_count)),
                preview=_make_preview(raw),
            )
            self._items.insert(0, entry)
            # Evict oldest unpinned entries first so pinned clips always stay safe
            while len(self._items) > self._max_items:
                drop_idx = next((idx for idx in range(len(self._items) - 1, -1, -1) if not self._items[idx].pinned), -1)
                if drop_idx < 0:
                    break
                self._items.pop(drop_idx)
            return entry

    def list_items(self, query: str = "", category: str = "all") -> list[ClipEntry]:
        q = (query or "").strip().lower()
        cat = (category or "all").strip().lower()
        allowed = _CAT_MAP.get(cat)
        with self._lock:
            out: list[ClipEntry] = []
            for it in self._items:
                if cat == "pinned" and not it.pinned:
                    continue
                if allowed is not None and it.kind not in allowed:
                    continue
                if q and q not in it.text.lower() and q not in it.kind.lower():
                    continue
                out.append(it)
            # Pinned first, then most recently copied
            out.sort(key=lambda e: (0 if e.pinned else 1, -e.ts))
            return out

    def toggle_pin(self, entry_id: str) -> bool:
        with self._lock:
            for it in self._items:
                if it.id == entry_id:
                    it.pinned = not it.pinned
                    return it.pinned
        return False

    def delete(self, entry_id: str) -> bool:
        with self._lock:
            before = len(self._items)
            self._items = [it for it in self._items if it.id != entry_id]
            return len(self._items) != before

    def clear(self, keep_pinned: bool = True) -> int:
        with self._lock:
            before = len(self._items)
            self._items = [it for it in self._items if it.pinned] if keep_pinned else []
            return before - len(self._items)


_BLOCKED_SHELL_CLASSES = {
    "progman",
    "workerw",
    "shell_traywnd",
    "shell_secondarytraywnd",
    "dv2controlhost",
    "syslistview32",
    "directuihwnd",
    "cabinetwclass",
    "explorewclass",
    "startmenu",
    "windows.ui.core.corewindow",
}

_NATIVE_EDIT_CLASSES = (
    "edit",
    "richedit",
    "combobox",
    "textbox",
    "consolewindowclass",
    "cascadia_hosting_window_class",
    "mintty",
    "scintilla",
)


def classify_paste_window_class(class_name: str, has_caret: bool = False) -> str:
    """Classify a focused Win32 class name -> 'ok', 'blocked', or 'unknown' (needs UIA/cursor check)."""
    cls = (class_name or "").strip().lower()
    if not cls:
        return "blocked"
    if cls in _BLOCKED_SHELL_CLASSES:
        return "ok" if (has_caret and cls == "directuihwnd") else "blocked"
    if any(tok in cls for tok in _NATIVE_EDIT_CLASSES):
        return "ok"
    if has_caret:
        return "ok"
    return "unknown"


def _is_cursor_ibeam() -> bool:
    if os.name != "nt":
        return False
    try:
        u = ctypes.windll.user32
        VP = ctypes.c_void_p

        class _PT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        class _CI(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_ulong), ("flags", ctypes.c_ulong), ("hCursor", VP), ("pt", _PT)]

        u.LoadCursorW.argtypes = [VP, VP]
        u.LoadCursorW.restype = VP
        ci = _CI()
        ci.cbSize = ctypes.sizeof(_CI)
        if not u.GetCursorInfo(ctypes.byref(ci)) or not ci.hCursor:
            return False
        h_ibeam = u.LoadCursorW(None, VP(32513))  # OCR_IBEAM
        return bool(h_ibeam and int(ci.hCursor) == int(h_ibeam))
    except Exception:
        return False


def check_paste_target_allowed(
    hwnd: int = 0,
    uia_check: Callable[[], str] | None = None,
) -> tuple[bool, str]:
    """Ensure automatic paste ONLY runs inside real editable text areas (never desktop/shells/passwords).

    Returns (allowed, reason_note).
    """
    if os.name != "nt":
        return False, "not supported"
    try:
        u = ctypes.windll.user32
        VP = ctypes.c_void_p
        u.GetForegroundWindow.restype = VP
        u.GetWindowThreadProcessId.argtypes = [VP, ctypes.POINTER(ctypes.c_ulong)]
        u.GetClassNameW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_int]

        class _RECT(ctypes.Structure):
            _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long), ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

        class _GUITI(ctypes.Structure):
            _fields_ = [
                ("cbSize", ctypes.c_ulong), ("flags", ctypes.c_ulong),
                ("hwndActive", VP), ("hwndFocus", VP), ("hwndCapture", VP),
                ("hwndMenuOwner", VP), ("hwndMoveSize", VP), ("hwndCaret", VP),
                ("rcCaret", _RECT),
            ]

        target_hwnd = VP(hwnd) if hwnd else u.GetForegroundWindow()
        if not target_hwnd:
            return False, "no window"
        pid_c = ctypes.c_ulong(0)
        tid = u.GetWindowThreadProcessId(target_hwnd, ctypes.byref(pid_c))
        guiti = _GUITI()
        guiti.cbSize = ctypes.sizeof(_GUITI)
        focus_hwnd = target_hwnd
        has_caret = False
        if tid and u.GetGUIThreadInfo(tid, ctypes.byref(guiti)):
            if guiti.hwndFocus:
                focus_hwnd = guiti.hwndFocus
            has_caret = bool(guiti.hwndCaret)

        cb = ctypes.create_unicode_buffer(128)
        u.GetClassNameW(focus_hwnd, cb, 128)
        cls_name = cb.value or ""
        verdict = classify_paste_window_class(cls_name, has_caret=has_caret)

        # Always refuse password inputs even inside native Edit / browser fields!
        if uia_check is not None:
            if verdict in ("ok", "unknown"):
                u_res = uia_check()
                if u_res == "PWD":
                    return False, "password skip"
                if u_res == "OK" or (verdict == "ok" and u_res != "NO"):
                    return True, "editable"
                if verdict == "ok" and u_res == "NO":
                    # Native Edit/RichEdit/Console controls (e.g. Windows Terminal) may report NO via UIA
                    return True, "editable"
                return False, "not editable"
        else:
            if verdict == "ok":
                return True, "editable"
            if verdict == "unknown" and _is_cursor_ibeam():
                return True, "ibeam"
        return False, "not editable"
    except Exception:
        return False, "not editable"


def _send_ctrl_v_to_hwnd(hwnd: int) -> bool:
    """Restore focus to the previous window and emit a clean Ctrl+V via SendInput."""
    if os.name != "nt":
        return False
    try:
        u = ctypes.windll.user32
        VP = ctypes.c_void_p
        u.SetForegroundWindow.argtypes = [VP]
        u.SetForegroundWindow.restype = ctypes.c_int
        if hwnd:
            u.SetForegroundWindow(VP(hwnd))
        time.sleep(0.065)

        class _KI(ctypes.Structure):
            _fields_ = [
                ("wVk", ctypes.c_ushort), ("wScan", ctypes.c_ushort),
                ("dwFlags", ctypes.c_ulong), ("time", ctypes.c_ulong),
                ("dwExtraInfo", ctypes.c_size_t),
            ]

        class _INU(ctypes.Union):
            _fields_ = [("ki", _KI), ("pad", ctypes.c_byte * 32)]

        class _INPUT(ctypes.Structure):
            _fields_ = [("type", ctypes.c_ulong), ("u", _INU)]

        INPUT_KEYBOARD = 1
        KEYEVENTF_KEYUP = 0x0002
        VK_CONTROL, VK_V = 0x11, 0x56
        seq = (
            _INPUT(INPUT_KEYBOARD, _INU(ki=_KI(VK_CONTROL, 0, 0, 0, 0))),
            _INPUT(INPUT_KEYBOARD, _INU(ki=_KI(VK_V, 0, 0, 0, 0))),
            _INPUT(INPUT_KEYBOARD, _INU(ki=_KI(VK_V, 0, KEYEVENTF_KEYUP, 0, 0))),
            _INPUT(INPUT_KEYBOARD, _INU(ki=_KI(VK_CONTROL, 0, KEYEVENTF_KEYUP, 0, 0))),
        )
        arr = (_INPUT * len(seq))(*seq)
        sent = int(u.SendInput(len(seq), arr, ctypes.sizeof(_INPUT)))
        return sent == len(seq)
    except Exception:
        return False


class ClipboardDialog:
    """Frameless pure-black Clipboard Vault dialog positioned cleanly beside the cursor."""

    def __init__(
        self,
        vault: ClipboardVault,
        on_feedback: Callable[[str, bool], None] | None = None,
        on_internal_copy: Callable[[], None] | None = None,
        uia_edit_check: Callable[[], str] | None = None,
    ) -> None:
        self._vault = vault
        self._on_feedback = on_feedback or (lambda _m, _u=False: None)
        self._on_internal_copy = on_internal_copy or (lambda: None)
        self._uia_edit_check = uia_edit_check
        self._lock = threading.Lock()
        self._open = False
        self._close_fn: Callable[[], None] | None = None

    @property
    def is_open(self) -> bool:
        with self._lock:
            return self._open

    def toggle(self) -> None:
        with self._lock:
            if self._open:
                fn = self._close_fn
                if fn is not None:
                    fn()
                return
            self._open = True
        threading.Thread(target=self._run_window, daemon=True, name="cursor-me-clipvault").start()

    def open(self) -> None:
        with self._lock:
            if self._open:
                return
            self._open = True
        threading.Thread(target=self._run_window, daemon=True, name="cursor-me-clipvault").start()

    def _run_window(self) -> None:
        try:
            import tkinter as tk

            prev_hwnd = 0
            cx, cy = 500, 300
            if os.name == "nt":
                u = ctypes.windll.user32
                prev_hwnd = int(u.GetForegroundWindow() or 0)

                class _PT(ctypes.Structure):
                    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

                pt = _PT()
                if u.GetCursorPos(ctypes.byref(pt)):
                    cx, cy = int(pt.x), int(pt.y)

            root = tk.Tk()
            root.title("cursor.me clipboard")
            root.overrideredirect(True)
            root.attributes("-topmost", True)
            root.configure(bg="#040508")
            ico = BUNDLE_DIR / "web_ui" / "cursor_me.ico"
            if ico.exists():
                try:
                    root.iconbitmap(str(ico))
                except Exception:
                    pass

            try:
                sc = max(1.0, min(2.0, root.winfo_fpixels("1i") / 96.0))
            except Exception:
                sc = 1.0
            w, h = int(round(490 * sc)), int(round(360 * sc))
            sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
            px = max(12, min(sw - w - 12, cx + 14))
            py = max(12, min(sh - h - 12, cy + 14))
            root.geometry(f"{w}x{h}+{px}+{py}")

            close_req = {"yes": False}

            def _close() -> None:
                try:
                    root.destroy()
                except Exception:
                    pass

            with self._lock:
                self._close_fn = lambda: close_req.__setitem__("yes", True)

            def _poll_close() -> None:
                if close_req["yes"]:
                    _close()
                    return
                try:
                    root.after(80, _poll_close)
                except Exception:
                    pass

            root.after(80, _poll_close)

            outer = tk.Frame(root, bg="#040508", highlightbackground="#2d3342", highlightthickness=1)
            outer.pack(fill="both", expand=True)

            # Header
            hdr = tk.Frame(outer, bg="#090b10", padx=12, pady=7)
            hdr.pack(fill="x")
            tk.Label(hdr, text="cursor.me // clipboard vault", bg="#090b10", fg="#f8fafc", font=("Consolas", 9, "bold")).pack(side="left")
            cnt_lbl = tk.Label(hdr, text="", bg="#090b10", fg="#6b7280", font=("Consolas", 8))
            cnt_lbl.pack(side="right")

            # Search bar
            srch = tk.Frame(outer, bg="#040508", padx=12, pady=7)
            srch.pack(fill="x")
            tk.Label(srch, text=">", bg="#040508", fg="#34d399", font=("Consolas", 11, "bold")).pack(side="left", padx=(0, 7))
            q_var = tk.StringVar()
            entry = tk.Entry(
                srch, textvariable=q_var, bg="#040508", fg="#f8fafc", insertbackground="#34d399",
                relief="flat", font=("Consolas", 10, "bold"),
            )
            entry.pack(side="left", fill="x", expand=True)
            tk.Label(srch, text="ctrl+alt+v · esc", bg="#040508", fg="#52525b", font=("Consolas", 8)).pack(side="right")

            # Category filter chips
            cat_state = {"val": "all"}
            cat_btns: dict[str, tk.Button] = {}
            cats = tk.Frame(outer, bg="#040508", padx=12, pady=2)
            cats.pack(fill="x")

            tk.Frame(outer, bg="#181c26", height=1).pack(fill="x", pady=(6, 0))

            # History listbox
            listbox = tk.Listbox(
                outer,
                bg="#040508", fg="#e2e8f0",
                selectbackground="#121824", selectforeground="#34d399",
                activestyle="none", relief="flat", highlightthickness=0,
                font=("Consolas", 9), bd=0, exportselection=False,
            )
            listbox.pack(fill="both", expand=True, padx=8, pady=6)

            empty_lbl = tk.Label(
                outer, text="no clipboard items yet — copy links or text with ctrl+c\n(secrets & passwords are never saved)",
                bg="#040508", fg="#6b7280", font=("Consolas", 9), justify="center",
            )

            rows: list[ClipEntry] = []

            def _selected_entry() -> ClipEntry | None:
                if not rows:
                    return None
                sel = listbox.curselection()
                idx = int(sel[0]) if sel else 0
                if 0 <= idx < len(rows):
                    return rows[idx]
                return None

            def _refresh(*_args) -> None:
                rows.clear()
                listbox.delete(0, "end")
                items = self._vault.list_items(q_var.get(), cat_state["val"])
                rows.extend(items)
                now = time.time()
                for idx, it in enumerate(items):
                    badge, col = _KIND_BADGE.get(it.kind, ("TEXT", "#d4d4d8"))
                    pin = "*" if it.pinned else " "
                    age = _fmt_age(it.ts, now)
                    cln = f" [c{it.cleaned_count}]" if it.cleaned_count else ""
                    listbox.insert("end", f"{pin} [{badge:<4}] {it.preview:<44}{cln}  {age:>3}")
                    try:
                        listbox.itemconfig(idx, fg=col if it.kind in ("threat", "link") else "#d4d4d8")
                    except Exception:
                        pass
                cnt_lbl.config(text=f"{len(items)}/{self._vault.count} ram-only")
                if items:
                    empty_lbl.place_forget()
                    listbox.selection_set(0)
                else:
                    empty_lbl.place(relx=0.5, rely=0.54, anchor="center")
                for ck, cb in cat_btns.items():
                    on = (ck == cat_state["val"])
                    cb.config(bg="#14221c" if on else "#0a0c12", fg="#34d399" if on else "#71717a")

            for ck in ("all", "links", "code", "text", "pinned"):
                btn = tk.Button(
                    cats, text=ck, relief="flat", bd=0, padx=8, pady=2, font=("Consolas", 8, "bold"),
                    cursor="hand2", command=lambda c=ck: (cat_state.__setitem__("val", c), _refresh()),
                )
                btn.pack(side="left", padx=(0, 5))
                cat_btns[ck] = btn

            def _do_paste(clean_first: bool = False) -> None:
                it = _selected_entry()
                if it is None:
                    return
                txt = it.text
                if clean_first:
                    cleaned, removed = clean_tracking_url(txt)
                    if removed > 0:
                        txt = cleaned
                self._on_internal_copy()
                ok_copy = set_clipboard_text(txt)
                _close()
                if ok_copy:
                    def _paste_job() -> None:
                        if prev_hwnd and os.name == "nt":
                            try:
                                ctypes.windll.user32.SetForegroundWindow(ctypes.c_void_p(prev_hwnd))
                                time.sleep(0.05)
                            except Exception:
                                pass
                        allowed, reason = check_paste_target_allowed(prev_hwnd, uia_check=self._uia_edit_check)
                        if allowed and _send_ctrl_v_to_hwnd(prev_hwnd):
                            self._on_feedback("pasted clean link" if clean_first else "pasted from vault", it.kind == "threat")
                        else:
                            note = "password skip" if reason == "password skip" else "not editable"
                            self._on_feedback(f"copied · {note}", False)
                    threading.Thread(target=_paste_job, daemon=True).start()

            def _do_copy() -> None:
                it = _selected_entry()
                if it is None:
                    return
                self._on_internal_copy()
                if set_clipboard_text(it.text):
                    self._on_feedback("copied from vault", False)
                _close()

            def _do_pin() -> None:
                it = _selected_entry()
                if it is None:
                    return
                self._vault.toggle_pin(it.id)
                _refresh()

            def _do_del() -> None:
                it = _selected_entry()
                if it is None:
                    return
                self._vault.delete(it.id)
                _refresh()

            def _do_clear() -> None:
                self._vault.clear(keep_pinned=True)
                _refresh()

            def _move(delta: int) -> str:
                if not rows:
                    return "break"
                sel = listbox.curselection()
                idx = int(sel[0]) if sel else 0
                nxt = max(0, min(len(rows) - 1, idx + delta))
                listbox.selection_clear(0, "end")
                listbox.selection_set(nxt)
                listbox.see(nxt)
                return "break"

            # Action footer
            foot = tk.Frame(outer, bg="#090b10", padx=10, pady=7)
            foot.pack(fill="x")
            for lbl, fn, fg in (
                ("paste",       lambda: _do_paste(False), "#34d399"),
                ("clean+paste", lambda: _do_paste(True),  "#93c5fd"),
                ("pin",         _do_pin,                  "#f5c518"),
                ("del",         _do_del,                  "#fb7185"),
                ("clear",       _do_clear,                "#71717a"),
            ):
                tk.Button(
                    foot, text=lbl, command=fn,
                    bg="#121620", fg=fg, activebackground="#1c2230", activeforeground=fg,
                    relief="flat", bd=0, padx=7, pady=3, font=("Consolas", 8, "bold"), cursor="hand2",
                ).pack(side="left", padx=(0, 5))
            tk.Label(foot, text="enter paste · esc", bg="#090b10", fg="#52525b", font=("Consolas", 8)).pack(side="right")

            q_var.trace_add("write", _refresh)
            _refresh()

            for widget in (entry, listbox):
                widget.bind("<Return>", lambda _e: _do_paste(False))
                widget.bind("<Escape>", lambda _e: _close())
                widget.bind("<Down>", lambda _e: _move(1))
                widget.bind("<Up>", lambda _e: _move(-1))
                widget.bind("<Control-p>", lambda _e: (_do_pin(), "break")[1])
                widget.bind("<Control-c>", lambda _e: (_do_copy(), "break")[1])
                widget.bind("<Delete>", lambda _e: (_do_del(), "break")[1])
            listbox.bind("<Double-Button-1>", lambda _e: _do_paste(False))

            armed = {"ok": False}
            root.after(420, lambda: armed.__setitem__("ok", True))

            def _on_focus_out(_e) -> None:
                if armed["ok"]:
                    root.after(140, lambda: _close() if root.winfo_exists() and root.focus_get() is None else None)

            root.bind("<FocusOut>", _on_focus_out)
            root.lift()
            root.focus_force()
            entry.focus_force()
            root.mainloop()
        except Exception as exc:
            _log_err(exc)
        finally:
            with self._lock:
                self._open = False
                self._close_fn = None
