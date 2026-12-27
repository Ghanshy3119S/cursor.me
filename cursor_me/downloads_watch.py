"""Downloads Folder Sentinel — quietly inspects new files landing in ~/Downloads.

Zero background CPU hogging:
- Snapshots existing filenames on startup so it never spams old downloads.
- Ignores in-progress temp files (`.crdownload`, `.part`, `.tmp`, `.opdownload`).
- Inspects PE header (`MZ`), double extensions (e.g. `invoice.pdf.exe`), dangerous script
  types, ZIP inner executable entries, and NTFS `Zone.Identifier` (Mark of the Web).
"""

from __future__ import annotations

import os
import zipfile
from dataclasses import dataclass
from pathlib import Path

from .cursor_whisper import GLYPH_OK, GLYPH_SCAN, GLYPH_WARN

_IGNORED_EXTS = {".crdownload", ".part", ".tmp", ".opdownload", ".download", ".partial"}
_EXEC_EXTS = {".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".reg", ".lnk", ".dll", ".com"}
_ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".iso", ".tar", ".gz"}
_DOC_EXTS = {".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".txt", ".png", ".jpg", ".jpeg"}


@dataclass(frozen=True)
class DownloadFinding:
    filename: str
    severity: str  # "ok" | "warn" | "danger"
    whisper: str
    glyph: str
    detail: str


def _read_zone_id(path: Path) -> tuple[int, str]:
    """Read NTFS Zone.Identifier ADS (zone=3 means downloaded from internet)."""
    if os.name != "nt":
        return 0, ""
    try:
        ads_path = f"{path}:Zone.Identifier"
        with open(ads_path, "r", encoding="utf-8", errors="ignore") as f:
            txt = f.read(1024)
        zone = 0
        host = ""
        for line in txt.splitlines():
            low = line.strip().lower()
            if low.startswith("zoneid="):
                try:
                    zone = int(line.split("=", 1)[1].strip())
                except ValueError:
                    pass
            elif low.startswith("hosturl="):
                host = line.split("=", 1)[1].strip()
        return zone, host
    except OSError:
        return 0, ""


def inspect_downloaded_file(path: Path) -> DownloadFinding | None:
    """Inspect a newly arrived download and return a compact verdict for cursor whispers."""
    try:
        if not path.is_file():
            return None
        name = path.name
        low = name.lower()
        ext = path.suffix.lower()
        if ext in _IGNORED_EXTS or name.startswith("."):
            return None
        st = path.stat()
        size = st.st_size
        if size == 0:
            return None
    except OSError:
        return None

    parts = low.split(".")
    double_ext = len(parts) >= 3 and (f".{parts[-1]}" in _EXEC_EXTS) and (f".{parts[-2]}" in (_DOC_EXTS | _ARCHIVE_EXTS))
    zone_id, _ = _read_zone_id(path)
    from_web = zone_id >= 3

    # Peek magic bytes safely (never executes anything)
    magic = b""
    try:
        with path.open("rb") as f:
            magic = f.read(4)
    except OSError:
        pass
    is_pe = magic[:2] == b"MZ"

    if double_ext:
        short = name[:18]
        return DownloadFinding(name, "danger", f"double ext · {short}", GLYPH_WARN, f"Disguised executable name: {name}")

    if ext == ".scr" or ext == ".hta":
        return DownloadFinding(name, "danger", f"risky {ext} · caution", GLYPH_WARN, f"High-risk file type downloaded: {name}")

    if is_pe and ext in _DOC_EXTS:
        return DownloadFinding(name, "danger", f"fake {ext} is exe!", GLYPH_WARN, f"File {name} has PE executable header inside {ext}")

    if ext in _EXEC_EXTS or is_pe:
        short = ext or ".exe"
        src_note = "web " if from_web else ""
        return DownloadFinding(name, "warn", f"new {src_note}{short} · check", GLYPH_WARN, f"New executable downloaded: {name}")

    if ext == ".zip":
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()[:200]
                exec_inside = [n for n in names if Path(n).suffix.lower() in _EXEC_EXTS]
                if exec_inside:
                    return DownloadFinding(
                        name,
                        "warn",
                        f"zip has {len(exec_inside)} exe/scr",
                        GLYPH_SCAN,
                        f"Archive {name} contains {len(exec_inside)} executable/script file(s)",
                    )
                return DownloadFinding(name, "ok", f"zip ok · {len(names)} files", GLYPH_OK, f"Archive {name} looks clean ({len(names)} entries)")
        except Exception:
            return DownloadFinding(name, "warn", "zip unreadable · check", GLYPH_SCAN, f"Could not inspect zip archive {name}")

    if ext in _ARCHIVE_EXTS:
        return DownloadFinding(name, "ok", f"new {ext} · scan first", GLYPH_SCAN, f"Archive downloaded: {name}")

    return None


class DownloadsSentinel:
    """Polls ~/Downloads cheaply and reports only newly arrived interesting files."""

    def __init__(self, watch_dir: Path | None = None) -> None:
        self.watch_dir = watch_dir or (Path.home() / "Downloads")
        self._seen: set[str] = set()
        self._initialized = False

    def prime(self) -> None:
        self._seen.clear()
        try:
            if self.watch_dir.is_dir():
                for p in self.watch_dir.iterdir():
                    if p.is_file():
                        self._seen.add(p.name)
        except OSError:
            pass
        self._initialized = True

    def poll(self) -> list[DownloadFinding]:
        if not self._initialized:
            self.prime()
            return []
        findings: list[DownloadFinding] = []
        try:
            if not self.watch_dir.is_dir():
                return []
            current: set[str] = set()
            for p in self.watch_dir.iterdir():
                if not p.is_file():
                    continue
                current.add(p.name)
                if p.name in self._seen:
                    continue
                if p.suffix.lower() in _IGNORED_EXTS:
                    continue
                # Mark seen immediately so we don't repeat-whisper every 2.5s
                self._seen.add(p.name)
                res = inspect_downloaded_file(p)
                if res is not None:
                    findings.append(res)
            # Prune deleted filenames so re-downloading same filename re-triggers cleanly
            self._seen &= current
        except OSError:
            pass
        return findings
