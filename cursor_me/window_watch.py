"""Active window title watcher for mood-aware thought bubbles & fake-site / Tor hints."""

from __future__ import annotations

import ctypes
import os
import re
from dataclasses import dataclass

import psutil

# Suspicious / fake / phishing / Tor indicators checked against the active window title only
_TOR_TITLE_RE = re.compile(r"\b(tor browser|\.onion)\b", re.IGNORECASE)

_BAD_SITE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(paypa1|g00gle|arnazon|faceb00k|micros0ft|discrod|steancommunity|netfl1x)\b", re.I), "lookalike site"),
    (re.compile(r"\b(free[\s_-]?nitro|free[\s_-]?robux|free[\s_-]?vbucks)\b", re.I), "freebie scam lure"),
    (re.compile(r"\b(claim[\s_-]?airdrop|urgent.*wallet|connect wallet.*claim)\b", re.I), "crypto drain lure"),
    (re.compile(r"\b(your (pc|computer) is infected|call microsoft support|virus detected.*call)\b", re.I), "fake tech-support scare"),
    (re.compile(r"\b(account suspended.*verify|verify now.*24 hours|you won an? iphone)\b", re.I), "phishing lure"),
    (re.compile(r"\b(cracked? download|keygen free|hack tool download)\b", re.I), "sketchy download site"),
)

# Good-mood everyday browsing/app patterns -> quip category
_GOOD_MOOD_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("mood_youtube", ("youtube", "youtu.be", "shorts")),
    ("mood_music", ("spotify", "youtube music", "soundcloud", "apple music", "vlc")),
    ("mood_movies", ("netflix", "prime video", "disney+", "hotstar", "crunchyroll", "hulu")),
    ("mood_coding", ("visual studio code", "vs code", "cursor", "github", "stackoverflow", "stack overflow", "antigravity", "powershell", "terminal")),
    ("mood_gaming", ("steam", "epic games", "valorant", "minecraft", "fortnite", "roblox", "gta")),
    ("mood_chat", ("discord", "whatsapp", "telegram", "slack", "teams")),
    ("mood_reading", ("wikipedia", "reddit", "medium", "docs", "notion", "pdf")),
    ("mood_search", ("google search", "bing", "duckduckgo", "new tab")),
)

_BROWSER_PROCS = {
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
}


@dataclass(frozen=True)
class WindowSignal:
    kind: str       # "mood" | "bad_site" | "tor"
    category: str   # quip category
    label: str      # short human label
    title: str      # raw title snippet


def get_active_window_info() -> tuple[str, str]:
    """Return (window_title, process_name) for the current foreground window on Windows."""
    if os.name != "nt":
        return "", ""
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return "", ""
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return "", ""
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value.strip()

        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        proc_name = ""
        if pid.value:
            try:
                proc_name = psutil.Process(int(pid.value)).name() or ""
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                proc_name = ""
        return title, proc_name
    except Exception:
        return "", ""


def classify_window_title(title: str, proc_name: str = "") -> WindowSignal | None:
    """Classify the active window title into a good-mood thought, bad-site warning, or Tor alert."""
    clean = (title or "").strip()
    if not clean:
        return None
    low = clean.lower()
    proc_low = (proc_name or "").lower()

    # Ignore our own CMD console / overlay windows
    if "cursor.me" in low:
        return None

    # 1. Tor browser / .onion detection
    if _TOR_TITLE_RE.search(clean) or "tor browser" in proc_low:
        return WindowSignal(kind="tor", category="creepy_tor", label="Tor Browser", title=clean[:80])

    # 2. Fake / phishing / scam title heuristics
    for pat, label in _BAD_SITE_PATTERNS:
        if pat.search(clean):
            return WindowSignal(kind="bad_site", category="creepy_bad_site", label=label, title=clean[:80])

    # 3. Good-mood everyday browsing / app thoughts
    for cat, keywords in _GOOD_MOOD_PATTERNS:
        if any(k in low for k in keywords):
            # Ignore generic "new tab" unless inside a browser
            if cat == "mood_search" and "new tab" in low and proc_low not in _BROWSER_PROCS:
                continue
            label = keywords[0].title()
            return WindowSignal(kind="mood", category=cat, label=label, title=clean[:80])

    return None
