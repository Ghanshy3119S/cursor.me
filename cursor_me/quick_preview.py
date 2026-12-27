"""Frameless pure-black monospace Quick Preview popup for Explorer right-click."""

from __future__ import annotations

import tkinter as tk
from datetime import datetime
from pathlib import Path

from PIL import Image, ImageTk

from .powers import inspect_file_summary

_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico"}
_TEXT_EXTS = {
    ".txt", ".md", ".py", ".js", ".ts", ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".log", ".csv", ".html", ".css", ".xml", ".bat", ".ps1",
    ".sh", ".sql", ".c", ".cpp", ".h", ".rs", ".go", ".java",
}


def _fmt_size(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def run_quick_preview(target: str) -> int:
    path = Path(target)
    if not path.exists() or not path.is_file():
        return 1

    info = inspect_file_summary(path)
    ext = str(info["ext"])
    risks: list[str] = list(info["risks"])  # type: ignore[arg-type]

    root = tk.Tk()
    root.title(f"cursor.me preview // {info['name']}")
    root.configure(bg="#000000")
    root.attributes("-topmost", True)
    root.overrideredirect(True)

    # Outer hairline frame
    outer = tk.Frame(root, bg="#000000", highlightbackground="#fb7185" if risks else "#262626", highlightthickness=1)
    outer.pack(fill="both", expand=True)

    # Header bar
    hdr = tk.Frame(outer, bg="#000000", padx=14, pady=10)
    hdr.pack(fill="x")
    tk.Label(hdr, text=str(info["name"]), bg="#000000", fg="#f5f5f5", font=("Consolas", 11, "bold")).pack(side="left")
    tk.Button(
        hdr, text="[esc]", command=root.destroy,
        bg="#000000", fg="#666666", activeforeground="#fb7185",
        relief="flat", bd=0, font=("Consolas", 10), cursor="hand2",
    ).pack(side="right")

    tk.Frame(outer, bg="#1a1a1a", height=1).pack(fill="x")

    # Meta strip
    mtime_str = datetime.fromtimestamp(float(info["mtime"])).strftime("%Y-%m-%d %H:%M")  # type: ignore[arg-type]
    meta_txt = f"{_fmt_size(int(info['size']))}  ·  {mtime_str}  ·  sha256: {str(info['sha256'])[:16]}..."  # type: ignore[arg-type]
    tk.Label(outer, text=meta_txt, bg="#000000", fg="#666666", font=("Consolas", 9), anchor="w", padx=14, pady=6).pack(fill="x")

    if risks:
        tk.Label(
            outer,
            text="[warn] " + " · ".join(risks),
            bg="#19090e",
            fg="#fda4af",
            font=("Consolas", 9, "bold"),
            anchor="w",
            padx=14,
            pady=6,
        ).pack(fill="x")

    # Body preview
    body = tk.Frame(outer, bg="#000000", padx=14, pady=10)
    body.pack(fill="both", expand=True)

    w, h = 640, 440
    if ext in _IMAGE_EXTS:
        try:
            im = Image.open(path)
            orig_w, orig_h = im.size
            im.thumbnail((580, 320), Image.Resampling.LANCZOS)
            photo = ImageTk.PhotoImage(im)
            lbl = tk.Label(body, image=photo, bg="#050505", bd=0)
            lbl.image = photo  # type: ignore[attr-defined]
            lbl.pack(pady=4)
            tk.Label(body, text=f"{orig_w}×{orig_h} px", bg="#000000", fg="#525252", font=("Consolas", 9)).pack()
        except Exception as exc:
            tk.Label(body, text=f"image decode failed: {exc}", bg="#000000", fg="#fb7185", font=("Consolas", 9)).pack()
    elif ext in _TEXT_EXTS or int(info["size"]) <= 128 * 1024 and not info["is_pe"]:  # type: ignore[arg-type]
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()[:120]
            txt = tk.Text(
                body, bg="#050505", fg="#d4d4d4", insertbackground="#ffffff",
                font=("Consolas", 9), relief="flat", bd=0, wrap="none",
                highlightbackground="#1a1a1a", highlightthickness=1,
            )
            txt.insert("1.0", "\n".join(lines) if lines else "(empty file)")
            txt.configure(state="disabled")
            txt.pack(fill="both", expand=True)
        except OSError as exc:
            tk.Label(body, text=f"read error: {exc}", bg="#000000", fg="#fb7185", font=("Consolas", 9)).pack()
    else:
        w, h = 520, 230
        lines = [
            f"path:   {info['path']}",
            f"type:   {'windows PE executable' if info['is_pe'] else (ext or 'binary')}",
            f"sha256: {info['sha256']}",
        ]
        if info["zip_entries"] is not None:
            lines.append(f"items:  {info['zip_entries']} entries inside archive")
        lines.append("")
        lines.append("safe check: " + ("RISK FLAGGED — inspect carefully!" if risks else "no obvious filename/header tricks"))
        tk.Label(
            body,
            text="\n".join(lines),
            bg="#000000",
            fg="#a3a3a3",
            font=("Consolas", 9),
            justify="left",
            anchor="w",
            wraplength=490,
        ).pack(fill="both", expand=True)

    # Center on primary screen
    root.update_idletasks()
    sw = root.winfo_screenwidth()
    sh = root.winfo_screenheight()
    x = max(0, (sw - w) // 2)
    y = max(0, (sh - h) // 2)
    root.geometry(f"{w}x{h}+{x}+{y}")

    # Close effortlessly on Esc / Space / Return
    root.bind("<Escape>", lambda e: root.destroy())
    root.bind("<space>", lambda e: root.destroy())
    root.bind("<Return>", lambda e: root.destroy())
    root.focus_force()
    root.mainloop()
    return 0
