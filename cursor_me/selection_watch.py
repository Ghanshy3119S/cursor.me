"""Smart, privacy-safe drag-select, clipboard, and instant warm UIA selection scanner.

Features:
- Watches Windows `GetClipboardSequenceNumber()` (zero-overhead integer check) for Ctrl+C.
- `WarmUiaReader`: ONE persistent hidden PowerShell UIAutomationClient worker (~2ms reads
  after startup, zero clipboard modification, skips password fields, falls back from
  FocusedElement to FromPoint(x, y) ancestor walk).
- Never logs clipboard/selected text to disk and never echoes secrets/API keys back on screen.
"""

from __future__ import annotations

import base64
import ctypes
import ipaddress
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlparse

from .cursor_whisper import GLYPH_OK, GLYPH_SCAN, GLYPH_TOR, GLYPH_WARN, GLYPH_WIFI
from .netinfo import run_hidden_cmd
from .window_watch import classify_window_title

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_DOMAIN_IN_TEXT_RE = re.compile(
    r"(?<![\\/@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|dev|app|co|ai|me|in|gov|edu|xyz|top|zip|click|onion|ru|cn|tk|ml|ga|cf|info|biz|gg|tv|cc|uk|de|fr|jp|example)\b"
    r"(?![\\\w])",
    re.IGNORECASE,
)
_REAL_WEB_TLDS = {
    "com", "net", "org", "io", "dev", "app", "co", "ai", "me", "in", "gov", "edu",
    "xyz", "top", "zip", "click", "onion", "ru", "cn", "tk", "ml", "ga", "cf",
    "info", "biz", "gg", "tv", "cc", "uk", "de", "fr", "jp", "ca", "au", "eu",
    "nl", "se", "ch", "es", "it", "br", "kr", "sg", "us", "example", "site", "online",
    "store", "tech", "cloud", "club", "page", "link", "live", "news", "blog",
}
_CODE_IDENT_PREFIXES = {
    "self", "this", "os", "sys", "window", "document", "console", "app", "ctrl",
    "config", "state", "monitor", "props", "user", "file", "dir", "path", "node",
    "json", "math", "time", "date", "log", "obj", "res", "req", "btn", "el", "div",
    "main", "test", "my", "foo", "bar", "baz", "control", "index", "style", "script",
    "data", "item", "items", "list", "dict", "proc", "cur", "src", "dst", "out",
}
_FILE_EXT_RE = re.compile(
    r"^[A-Za-z0-9._-]+\.(?:py|js|ts|tsx|jsx|css|html|json|xml|ya?ml|md|txt|csv|log|ini|cfg|toml|exe|dll|bat|ps1|cmd|sh|zip|rar|7z|png|jpe?g|gif|svg|ico|cur|ani|mp3|mp4|wav|pdf|docx?|xlsx?|pptx?|sql|java|cpp|hpp|c|h|cs|go|rs|rb|php|swift|kt|vue|map|lock|env|tmp|bak)$",
    re.IGNORECASE,
)
_WIN_OR_UNIX_PATH_RE = re.compile(r"(?:^[A-Za-z]:\\|\\\\[\w.-]+\\|(?:^|[\s\"'])/(?:Users|home|etc|var|opt|tmp|mnt|c|d|e)/)", re.IGNORECASE)
_CODE_NOISE_RE = re.compile(r"(?:\(\)|=>|->|::|;\s*$|[{}\[\]]|\\)")
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.IGNORECASE)
_IPV4_ONLY_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|"
    r"AKIA[0-9A-Z]{16}|-----BEGIN .*PRIVATE KEY-----|bearer\s+[A-Za-z0-9._-]{20,}|"
    r"password\s*[:=]\s*\S+)",
    re.IGNORECASE,
)
_ERROR_RE = re.compile(r"(traceback \(most recent|exception:|syntaxerror|typeerror|keyerror|error\s*:|nullpointer|segfault)", re.I)
_CODE_RE = re.compile(r"(\bdef\s+\w+\(|\bclass\s+\w+|\bfunction\s+\w+|\bconst\s+\w+\s*=|\bimport\s+\w+|\bSELECT\s+.+\bFROM\b)", re.I)


@dataclass(frozen=True)
class SelectionInfo:
    """Structured classification distinguishing real links from plain text/code/paths."""

    kind: str  # threat | secret | link | ip | email | hash | error | json | code | file | text
    message: str
    glyph: str
    is_link: bool = False
    urgent: bool = False

_WARM_UIA_PS = (
    "Add-Type -AssemblyName UIAutomationClient;"
    "Add-Type -AssemblyName WindowsBase;"
    "function Read-Sel($el){"
    "  if($null -eq $el){return ''};"
    "  try{if($el.Current.IsPassword){return ''}}catch{return ''};"
    "  $tp=$null;"
    "  try{if($el.TryGetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern,[ref]$tp)){"
    "    $sel=$tp.GetSelection();"
    "    if($sel -and $sel.Length -gt 0){$t=$sel[0].GetText(512);if($t){return $t}}"
    "  }}catch{};"
    "  return ''"
    "};"
    "function Check-Edit($el){"
    "  if($null -eq $el){return 'NO'};"
    "  try{"
    "    if($el.Current.IsPassword){return 'PWD'};"
    "    if(-not $el.Current.IsEnabled){return 'NO'};"
    "    $ct=$el.Current.ControlType.ProgrammaticName;"
    "    $vp=$null;"
    "    if($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern,[ref]$vp)){"
    "      if($vp.Current.IsReadOnly){return 'NO'};"
    "      if($ct -eq 'ControlType.Edit' -or $ct -eq 'ControlType.ComboBox' -or $ct -eq 'ControlType.Document'){return 'OK'}"
    "    };"
    "    $tp=$null;"
    "    if($ct -eq 'ControlType.Edit' -or $ct -eq 'ControlType.ComboBox'){return 'OK'};"
    "    if($ct -eq 'ControlType.Document' -and $el.Current.HasKeyboardFocus){"
    "      if($el.TryGetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern,[ref]$tp)){return 'OK'}"
    "    };"
    "  }catch{};"
    "  return 'NO'"
    "};"
    "[Console]::Out.WriteLine('READY');[Console]::Out.Flush();"
    "while($true){"
    "  $line=[Console]::In.ReadLine();"
    "  if($null -eq $line -or $line -eq 'QUIT'){break};"
    "  $txt='';"
    "  try{"
    "    if($line -eq 'EDIT'){"
    "      $r=Check-Edit([System.Windows.Automation.AutomationElement]::FocusedElement);"
    "      [Console]::Out.WriteLine($r);[Console]::Out.Flush();continue"
    "    };"
    "    $txt=Read-Sel([System.Windows.Automation.AutomationElement]::FocusedElement);"
    "    if(-not $txt -and $line -match '^PT:(-?\\d+),(-?\\d+)$'){"
    "      $pt=New-Object System.Windows.Point([double]$Matches[1],[double]$Matches[2]);"
    "      $cur=[System.Windows.Automation.AutomationElement]::FromPoint($pt);"
    "      for($i=0;$i -lt 8 -and $null -ne $cur -and -not $txt;$i++){"
    "        $txt=Read-Sel($cur);"
    "        $cur=[System.Windows.Automation.TreeWalker]::RawViewWalker.GetParent($cur);"
    "      }"
    "    }"
    "    $b=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($txt -as [string])));"
    "    [Console]::Out.WriteLine($b)"
    "  }catch{[Console]::Out.WriteLine('')}"
    "  [Console]::Out.Flush()"
    "}"
)


def get_clipboard_seq_num() -> int:
    """Return Windows clipboard sequence counter (zero overhead integer check)."""
    if os.name != "nt":
        return 0
    try:
        return int(ctypes.windll.user32.GetClipboardSequenceNumber())
    except Exception:
        return 0


class WarmUiaReader:
    """Persistent hidden PowerShell UI Automation reader (~2ms per selection read)."""

    def __init__(self, idle_unload_s: float = 45.0) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._ready = False
        self._closed = False
        self._last_used = 0.0
        self._idle_unload_s = float(idle_unload_s)

    @property
    def is_warm(self) -> bool:
        with self._lock:
            return bool(self._proc is not None and self._proc.poll() is None and self._ready)

    def maybe_unload_idle(self) -> bool:
        """Free ~90MB PowerShell/conhost RAM automatically when unused."""
        with self._lock:
            if self._proc is None:
                return False
            if (time.monotonic() - self._last_used) >= self._idle_unload_s:
                self._kill_locked()
                return True
            return False

    def start(self) -> bool:
        if os.name != "nt" or self._closed:
            return False
        with self._lock:
            return self._ensure_proc_locked()

    def _ensure_proc_locked(self) -> bool:
        if self._closed:
            return False
        if self._proc is not None and self._proc.poll() is None and self._ready:
            return True
        self._kill_locked()
        try:
            proc = subprocess.Popen(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", _WARM_UIA_PS],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                creationflags=0x08000000,  # CREATE_NO_WINDOW
            )
            line = (proc.stdout.readline() or "").strip() if proc.stdout else ""
            if line == "READY":
                self._proc = proc
                self._ready = True
                return True
            try:
                proc.terminate()
            except Exception:
                pass
        except Exception:
            pass
        return False

    def read(self, pt_x: int | None = None, pt_y: int | None = None) -> str:
        """Read highlighted text (never touches clipboard, always skips password fields)."""
        if os.name != "nt" or self._closed:
            return ""
        with self._lock:
            self._last_used = time.monotonic()
            if not self._ensure_proc_locked() or self._proc is None:
                return ""
            cmd = f"PT:{int(pt_x)},{int(pt_y)}\n" if (pt_x is not None and pt_y is not None) else "READ\n"
            try:
                assert self._proc.stdin is not None and self._proc.stdout is not None
                self._proc.stdin.write(cmd)
                self._proc.stdin.flush()
                raw_b64 = (self._proc.stdout.readline() or "").strip()
                if not raw_b64:
                    return ""
                return base64.b64decode(raw_b64).decode("utf-8", errors="ignore").strip()
            except Exception:
                self._kill_locked()
                return ""

    def check_focus_editable(self) -> str:
        """Return 'OK' (editable input/editor), 'PWD' (password box), or 'NO' (read-only/other)."""
        if os.name != "nt" or self._closed:
            return "NO"
        with self._lock:
            self._last_used = time.monotonic()
            if not self._ensure_proc_locked() or self._proc is None:
                return "NO"
            try:
                assert self._proc.stdin is not None and self._proc.stdout is not None
                self._proc.stdin.write("EDIT\n")
                self._proc.stdin.flush()
                res = (self._proc.stdout.readline() or "").strip().upper()
                return res if res in ("OK", "PWD", "NO") else "NO"
            except Exception:
                self._kill_locked()
                return "NO"

    def _kill_locked(self) -> None:
        self._ready = False
        if self._proc is not None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.write("QUIT\n")
                    self._proc.stdin.flush()
            except Exception:
                pass
            try:
                self._proc.terminate()
            except Exception:
                pass
            self._proc = None

    def stop(self) -> None:
        self._closed = True
        with self._lock:
            self._kill_locked()


def _is_likely_bare_domain(candidate: str, full_raw: str) -> bool:
    """Reject filenames, file paths, and code identifiers masquerading as web domains."""
    dom = (candidate or "").strip().lower().removeprefix("www.")
    if not _DOMAIN_RE.match(dom) or "." not in dom or len(dom) > 64:
        return False
    parts = dom.split(".")
    tld = parts[-1]
    if tld not in _REAL_WEB_TLDS:
        return False
    if _FILE_EXT_RE.match(dom):
        return False
    # Ambiguous short TLDs used frequently in code/folders (e.g. self.app, control.me, main.dev)
    if tld in {"app", "dev", "io", "me", "ai", "in", "co", "cc", "tv"} and len(parts) == 2:
        if parts[0] in _CODE_IDENT_PREFIXES:
            return False
    if _WIN_OR_UNIX_PATH_RE.search(full_raw) or _CODE_NOISE_RE.search(full_raw):
        return False
    return True


def classify_selection_detailed(text: str) -> SelectionInfo | None:
    """Accurately classify selected/copied text and clearly distinguish real links from text."""
    raw = (text or "").strip()
    if not raw or len(raw) > 2000:
        return None

    # 1. Privacy guard: never echo secrets/keys/passwords — just give a calm warning
    if _SECRET_RE.search(raw):
        return SelectionInfo("secret", "secret · keep private", GLYPH_WARN, is_link=False, urgent=True)

    # 2. Full URL inspection FIRST (clearly tagged as real link/threat)
    url_m = _URL_RE.search(raw)
    if url_m and len(raw.split()) <= 10:
        url = url_m.group(0).rstrip(").,;\"'")
        sig = classify_window_title(url)
        if sig and sig.kind == "tor":
            return SelectionInfo("threat", "tor / .onion link", GLYPH_TOR, is_link=True, urgent=True)
        if sig and sig.kind == "bad_site":
            return SelectionInfo("threat", "fake link · careful", GLYPH_WARN, is_link=True, urgent=True)
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            return SelectionInfo("link", "weird url · check", GLYPH_WARN, is_link=True, urgent=True)
        if _IPV4_ONLY_RE.match(host):
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_private:
                    return SelectionInfo("link", "local ip link", GLYPH_WIFI, is_link=True, urgent=False)
                return SelectionInfo("threat", "raw ip link · risky", GLYPH_WARN, is_link=True, urgent=True)
            except ValueError:
                pass
        short = host.removeprefix("www.")
        if parsed.scheme.lower() == "http":
            return SelectionInfo("link", f"http link · {short[:16]}", GLYPH_WARN, is_link=True, urgent=True)
        return SelectionInfo("link", f"link · {short[:18]} · ok", GLYPH_OK, is_link=True, urgent=False)

    # 3. Tor / phishing mention in non-URL short text (skip code/file paths)
    if not _WIN_OR_UNIX_PATH_RE.search(raw):
        sig = classify_window_title(raw)
        if sig and sig.kind == "tor":
            return SelectionInfo("threat", "tor / .onion link", GLYPH_TOR, is_link=True, urgent=True)
        if sig and sig.kind == "bad_site":
            return SelectionInfo("threat", "fake link · careful", GLYPH_WARN, is_link=True, urgent=True)

    # 4. Bare IPv4 address
    if _IPV4_ONLY_RE.match(raw):
        try:
            ip = ipaddress.ip_address(raw)
            if ip.is_loopback:
                return SelectionInfo("ip", "localhost · this pc", GLYPH_OK, is_link=False, urgent=False)
            if ip.is_private:
                return SelectionInfo("ip", "lan ip · local wifi", GLYPH_WIFI, is_link=False, urgent=False)
            return SelectionInfo("ip", "public ip · external", GLYPH_SCAN, is_link=False, urgent=False)
        except ValueError:
            pass

    # 5. Email address (never confused with a website link)
    if _EMAIL_RE.match(raw):
        return SelectionInfo("email", "email · check sender", GLYPH_OK, is_link=False, urgent=False)

    # 6. File path or filename (explicitly NOT a web link!)
    if _WIN_OR_UNIX_PATH_RE.search(raw) or (len(raw.split()) == 1 and _FILE_EXT_RE.match(raw)):
        return SelectionInfo("file", "file · not a link", GLYPH_OK, is_link=False, urgent=False)

    # 7. Genuine bare web domain (strictly filtered against code/file extensions)
    if _is_likely_bare_domain(raw, raw):
        short = raw.lower().removeprefix("www.")
        if short.endswith(".onion"):
            return SelectionInfo("threat", "tor / .onion link", GLYPH_TOR, is_link=True, urgent=True)
        return SelectionInfo("link", f"link · {short[:18]}", GLYPH_OK, is_link=True, urgent=False)
    if len(raw.split()) <= 6:
        dm = _DOMAIN_IN_TEXT_RE.search(raw)
        if dm and _is_likely_bare_domain(dm.group(0), raw):
            short = dm.group(0).lower().removeprefix("www.")
            if short.endswith(".onion"):
                return SelectionInfo("threat", "tor / .onion link", GLYPH_TOR, is_link=True, urgent=True)
            return SelectionInfo("link", f"link · {short[:18]}", GLYPH_OK, is_link=True, urgent=False)

    # 8. Crypto / file checksum hash (MD5=32, SHA1=40, SHA256=64, SHA512=128)
    if _HEX_HASH_RE.match(raw):
        if len(raw) == 64:
            return SelectionInfo("hash", "sha256 hash", GLYPH_OK, is_link=False, urgent=False)
        if len(raw) == 32:
            return SelectionInfo("hash", "md5 hash (weak)", GLYPH_WARN, is_link=False, urgent=False)
        if len(raw) == 40:
            return SelectionInfo("hash", "sha1 hash", GLYPH_OK, is_link=False, urgent=False)
        if len(raw) == 128:
            return SelectionInfo("hash", "sha512 hash", GLYPH_OK, is_link=False, urgent=False)

    # 9. Error / JSON / Code (clearly marked non-link when manually checked; quiet on drag!)
    if _ERROR_RE.search(raw):
        return SelectionInfo("error", "error · not a link", GLYPH_SCAN, is_link=False, urgent=False)
    if (raw.startswith("{") and raw.endswith("}")) or (raw.startswith("[") and raw.endswith("]")):
        return SelectionInfo("json", "json · not a link", GLYPH_OK, is_link=False, urgent=False)
    if _CODE_RE.search(raw):
        return SelectionInfo("code", "code · not a link", GLYPH_OK, is_link=False, urgent=False)

    # 10. Ordinary plain text / identifier (ONLY surfaced when user explicitly asks via Ctrl+Alt+D!)
    if raw and len(raw) <= 180:
        return SelectionInfo("text", "text · not a link", GLYPH_OK, is_link=False, urgent=False)
    return None


def classify_auto_selection(text: str, source: str = "drag") -> SelectionInfo | None:
    """Quiet, non-annoying classifier for automatic drag-select and clipboard events.

    - Drag-select: speaks ONLY for links, threats, secrets, IPs, and hashes — 100% silent
      on plain text, sentences, code, JSON, file paths, and casual emails!
    - Copy (Ctrl+C): also mentions emails and errors; still 100% silent on plain text/code/files.
    - Manual (Ctrl+Alt+D): returns full classification including `text/code/file · not a link`.
    """
    info = classify_selection_detailed(text)
    if info is None:
        return None
    if source == "manual":
        return info
    if source == "copy":
        return info if info.kind in ("threat", "secret", "link", "ip", "hash", "email", "error") else None
    # Default: "drag" — stay completely invisible unless it's genuinely link/security-relevant!
    return info if info.kind in ("threat", "secret", "link", "ip", "hash") else None


def classify_selection_text(text: str) -> tuple[str, str] | None:
    """Return (whisper_text, glyph) for interesting text (no noisy 'N words · clean' spam)."""
    info = classify_selection_detailed(text)
    if info is None or info.kind in ("text", "file"):
        return None
    return (info.message, info.glyph)


def read_uia_selection() -> str:
    """One-shot fallback UI Automation read (prefer WarmUiaReader for instant drags)."""
    if os.name != "nt":
        return ""
    ps_script = (
        "Add-Type -AssemblyName UIAutomationClient;"
        "$el=[System.Windows.Automation.AutomationElement]::FocusedElement;"
        "if($null -eq $el -or $el.Current.IsPassword){exit 0};"
        "$tp=$null;"
        "if($el.TryGetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern,[ref]$tp)){"
        "$sel=$tp.GetSelection();"
        "if($sel -and $sel.Length -gt 0){[Console]::Out.Write($sel[0].GetText(512))}}"
    )
    out = run_hidden_cmd(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        timeout=3.5,
    )
    return (out or "").strip()
