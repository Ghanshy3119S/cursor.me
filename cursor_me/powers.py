"""One-click Windows powers for cursor.me (DNS shields, hosts ad/adult block, context menu, clipboard check).

Every system change is:
- Explicit (never runs silently on startup)
- Strictly tagged & 100% reversible in one click
- Guarded with clean Admin checks when required
"""

from __future__ import annotations

import ctypes
import os
import re
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

from .config import ROOT_DIR
from .netinfo import is_admin, run_hidden_cmd
from .window_watch import classify_window_title

if os.name == "nt":
    import winreg

HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
CONTEXT_MENU_KEY = r"Software\Classes\*\shell\cursor.meQuickPreview"

# DNS presets: key -> (label, short_desc, [primary, secondary] or [] for DHCP)
DNS_PRESETS: dict[str, tuple[str, str, list[str]]] = {
    "dhcp":              ("auto (dhcp)",       "router / isp default dns",                 []),
    "cloudflare":        ("cloudflare",        "fast private dns (1.1.1.1)",               ["1.1.1.1", "1.0.0.1"]),
    "adguard_ads":       ("adguard ads",       "blocks ads & trackers everywhere",         ["94.140.14.14", "94.140.15.15"]),
    "cloudflare_family": ("cf family",         "blocks malware + adult/porn sites",        ["1.1.1.3", "1.0.0.3"]),
    "adguard_family":    ("adguard family",    "ads + trackers + malware + porn ban",      ["94.140.14.15", "94.140.15.16"]),
    "quad9":             ("quad9 security",    "blocks known malware & phishing domains",  ["9.9.9.9", "149.112.112.112"]),
}

# Curated, safe core ad/tracker/telemetry domains (Brave-style extra system layer)
AD_BLOCK_DOMAINS: tuple[str, ...] = (
    "doubleclick.net", "ad.doubleclick.net", "googleads.g.doubleclick.net",
    "pagead2.googlesyndication.com", "googlesyndication.com", "googleadservices.com",
    "adservice.google.com", "ads.google.com", "adsense.google.com",
    "googletagmanager.com", "googletagservices.com",
    "ads.youtube.com", "youtube-ui.l.google.com",
    "ads-twitter.com", "analytics.twitter.com",
    "connect.facebook.net", "an.facebook.com", "pixel.facebook.com",
    "ads.tiktok.com", "analytics.tiktok.com",
    "scorecardresearch.com", "sb.scorecardresearch.com",
    "outbrain.com", "widgets.outbrain.com", "taboola.com", "cdn.taboola.com",
    "adnxs.com", "ib.adnxs.com", "criteo.com", "static.criteo.net", "criteo.net",
    "pubmatic.com", "ads.pubmatic.com", "rubiconproject.com", "fastlane.rubiconproject.com",
    "openx.net", "rtb.openx.net", "casalemedia.com", "indexww.com",
    "popads.net", "popcash.net", "propellerads.com", "exoclick.com", "trafficjunky.net",
    "mgid.com", "revcontent.com", "zedo.com", "advertising.com", "adroll.com",
    "quantserve.com", "moatads.com", "adsrvr.org", "demdex.net", "krxd.net",
    "hotjar.com", "static.hotjar.com", "mixpanel.com", "segment.io", "amplitude.com",
    "branch.io", "app-measurement.com", "bat.bing.com", "ads.linkedin.com",
    "ads.reddit.com", "events.redditmedia.com", "amazon-adsystem.com", "aax.amazon-adsystem.com",
)

# High-traffic adult domains for optional double-layer hosts ban alongside Family DNS
ADULT_BLOCK_DOMAINS: tuple[str, ...] = (
    "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
    "youporn.com", "tube8.com", "spankbang.com", "chaturbate.com", "onlyfans.com",
    "stripchat.com", "bongacams.com", "cam4.com", "livejasmin.com", "brazzers.com",
    "bangbros.com", "naughtyamerica.com", "eporner.com", "hqporner.com", "beeg.com",
    "tnaflix.com", "txxx.com", "hclips.com", "drtuber.com", "motherless.com",
    "rule34.xxx", "nhentai.net", "hanime.tv", "porntrex.com", "daftsex.com",
)

_IP_URL_RE = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s]+", re.IGNORECASE)


@dataclass(frozen=True)
class PowerResult:
    ok: bool
    message: str
    needs_admin: bool = False


def _markers(tag: str) -> tuple[str, str]:
    up = tag.upper()
    return f"# >>> cursor.me-{up}-BEGIN >>>", f"# <<< cursor.me-{up}-END <<<"


def has_hosts_block(content: str, tag: str) -> bool:
    begin, end = _markers(tag)
    return begin in content and end in content


def toggle_hosts_block(content: str, tag: str, domains: tuple[str, ...], enable: bool) -> str:
    """Safely insert or cleanly remove ONLY our marked block in hosts file text."""
    begin, end = _markers(tag)
    pattern = re.compile(rf"\r?\n?{re.escape(begin)}.*?{re.escape(end)}\r?\n?", re.DOTALL)
    cleaned = pattern.sub("\n", content or "")
    cleaned = cleaned.rstrip("\r\n") + ("\n" if cleaned.strip() else "")
    if not enable:
        return cleaned

    lines = [begin]
    for dom in domains:
        d = dom.strip().lower()
        if not d:
            continue
        lines.append(f"0.0.0.0 {d}")
        if not d.startswith("www.") and d.count(".") == 1:
            lines.append(f"0.0.0.0 www.{d}")
    lines.append(end)
    block = "\n".join(lines) + "\n"
    if cleaned and not cleaned.endswith("\n\n"):
        return cleaned + "\n" + block
    return cleaned + block


def read_hosts_status(hosts_path: Path = HOSTS_PATH) -> tuple[bool, bool]:
    """Return (ads_block_active, adult_block_active)."""
    try:
        text = hosts_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False, False
    return has_hosts_block(text, "ADS"), has_hosts_block(text, "ADULT")


def set_hosts_block(tag: str, domains: tuple[str, ...], enable: bool, hosts_path: Path = HOSTS_PATH) -> PowerResult:
    if os.name == "nt" and hosts_path == HOSTS_PATH and not is_admin():
        return PowerResult(False, "need admin perms to edit hosts file", needs_admin=True)
    try:
        original = hosts_path.read_text(encoding="utf-8", errors="replace") if hosts_path.exists() else ""
        updated = toggle_hosts_block(original, tag, domains, enable)
        hosts_path.write_text(updated, encoding="utf-8")
        if os.name == "nt" and hosts_path == HOSTS_PATH:
            flush_dns_cache()
        verb = "enabled" if enable else "removed"
        return PowerResult(True, f"{tag.lower()} hosts block {verb} ({len(domains)} domains)")
    except PermissionError:
        return PowerResult(False, "permission denied (run as admin)", needs_admin=True)
    except OSError as exc:
        return PowerResult(False, f"hosts write failed: {exc}")


def get_active_interface_name() -> str:
    """Return the exact netsh interface alias for the connected non-loopback IPv4 adapter."""
    if os.name != "nt":
        return ""
    out = run_hidden_cmd(["netsh", "interface", "ipv4", "show", "interfaces"], timeout=4.0)
    fallback = ""
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        state = parts[3].lower()
        name = " ".join(parts[4:]).strip()
        if state != "connected":
            continue
        low = name.lower()
        if "loopback" in low:
            continue
        if not any(v in low for v in ("vethernet", "virtual", "hyper-v", "wsl")):
            return name
        if not fallback:
            fallback = name
    return fallback


def get_current_dns_preset(dns_servers: list[str]) -> str:
    """Identify which DNS preset matches the active DNS server list."""
    clean = [d.strip() for d in dns_servers if d and d.strip() != "0.0.0.0"]
    if not clean:
        return "dhcp"
    primary = clean[0]
    for key, (_, _, ips) in DNS_PRESETS.items():
        if ips and primary == ips[0]:
            return key
    return "custom"


def flush_dns_cache() -> PowerResult:
    if os.name != "nt":
        return PowerResult(False, "windows only")
    out = run_hidden_cmd(["ipconfig", "/flushdns"], timeout=5.0)
    if "successfully flushed" in out.lower():
        return PowerResult(True, "dns cache flushed")
    return PowerResult(True, out.strip().splitlines()[-1][:60] if out.strip() else "dns flush executed")


def apply_dns_preset(preset_key: str) -> PowerResult:
    if os.name != "nt":
        return PowerResult(False, "windows only")
    if preset_key not in DNS_PRESETS:
        return PowerResult(False, f"unknown dns preset: {preset_key}")
    if not is_admin():
        return PowerResult(False, "need admin perms to change dns", needs_admin=True)

    iface = get_active_interface_name()
    if not iface:
        return PowerResult(False, "no connected ipv4 interface found")

    label, _, ips = DNS_PRESETS[preset_key]
    if not ips:
        out = run_hidden_cmd(
            ["netsh", "interface", "ipv4", "set", "dnsservers", f"name={iface}", "source=dhcp"],
            timeout=6.0,
        )
    else:
        out = run_hidden_cmd(
            ["netsh", "interface", "ipv4", "set", "dnsservers", f"name={iface}", "static", ips[0], "primary"],
            timeout=6.0,
        )
        if len(ips) > 1:
            run_hidden_cmd(
                ["netsh", "interface", "ipv4", "add", "dnsservers", f"name={iface}", ips[1], "index=2"],
                timeout=6.0,
            )

    if "requires elevation" in out.lower() or "access is denied" in out.lower():
        return PowerResult(False, "need admin perms to change dns", needs_admin=True)

    flush_dns_cache()
    return PowerResult(True, f"dns set -> {label} ({iface})")


# ---------------------------------------------------------------------------
# Per-user Explorer Right-Click "Quick Preview (cursor.me)" context menu
# ---------------------------------------------------------------------------

def _get_pythonw_path() -> str:
    venv_pw = ROOT_DIR / ".venv" / "Scripts" / "pythonw.exe"
    if venv_pw.exists():
        return str(venv_pw)
    cand = Path(sys.executable)
    if cand.name.lower() == "python.exe":
        pw = cand.with_name("pythonw.exe")
        if pw.exists():
            return str(pw)
    return str(cand)


def is_context_menu_installed() -> bool:
    if os.name != "nt":
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, CONTEXT_MENU_KEY):
            return True
    except OSError:
        return False


def install_context_menu() -> PowerResult:
    if os.name != "nt":
        return PowerResult(False, "windows only")
    try:
        py = _get_pythonw_path()
        cmd = f'"{py}" -m cursor.me --preview "%1"'
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CONTEXT_MENU_KEY) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "Quick Preview (cursor.me)")
            winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, py)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CONTEXT_MENU_KEY + r"\command") as ck:
            winreg.SetValueEx(ck, "", 0, winreg.REG_SZ, cmd)
        return PowerResult(True, "right-click preview added to explorer")
    except OSError as exc:
        return PowerResult(False, f"context menu install failed: {exc}")


def remove_context_menu() -> PowerResult:
    if os.name != "nt":
        return PowerResult(False, "windows only")
    try:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, CONTEXT_MENU_KEY + r"\command")
        except FileNotFoundError:
            pass
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, CONTEXT_MENU_KEY)
        except FileNotFoundError:
            pass
        return PowerResult(True, "right-click preview removed")
    except OSError as exc:
        return PowerResult(False, f"context menu remove failed: {exc}")


# ---------------------------------------------------------------------------
# Clipboard link / text safety scanner
# ---------------------------------------------------------------------------

def get_clipboard_text() -> str:
    if os.name != "nt":
        return ""
    u = ctypes.windll.user32
    k = ctypes.windll.kernel32
    CF_UNICODETEXT = 13
    u.OpenClipboard.argtypes = [ctypes.c_void_p]
    u.GetClipboardData.argtypes = [ctypes.c_uint]
    u.GetClipboardData.restype = ctypes.c_void_p
    k.GlobalLock.argtypes = [ctypes.c_void_p]
    k.GlobalLock.restype = ctypes.c_void_p
    k.GlobalUnlock.argtypes = [ctypes.c_void_p]
    try:
        if not u.OpenClipboard(None):
            return ""
        try:
            handle = u.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return ""
            ptr = k.GlobalLock(handle)
            if not ptr:
                return ""
            try:
                return ctypes.wstring_at(ptr) or ""
            finally:
                k.GlobalUnlock(handle)
        finally:
            u.CloseClipboard()
    except Exception:
        return ""


def scan_text_safety(text: str) -> tuple[str, str]:
    """Return (level, short_verdict) for a copied link or snippet."""
    clean = (text or "").strip()
    if not clean:
        return "note", "clipboard is empty"
    sig = classify_window_title(clean)
    if sig and sig.kind == "tor":
        return "warn", "tor / .onion link detected"
    if sig and sig.kind == "bad_site":
        return "warn", f"risky link: {sig.label}"
    if _IP_URL_RE.search(clean):
        return "warn", "raw ip url (verify before opening)"
    if clean.lower().startswith("http://"):
        return "warn", "unencrypted http:// link"
    m = _URL_RE.search(clean)
    if m:
        return "ok", f"looks clean ({m.group(0)[:36]})"
    return "ok", "plain text looks safe"


def inspect_file_summary(file_path: Path) -> dict[str, object]:
    """Quick read-only safety & metadata summary for the Explorer right-click previewer."""
    import hashlib
    stat = file_path.stat()
    size = stat.st_size
    name = file_path.name
    ext = file_path.suffix.lower()
    path_low = str(file_path).lower()

    # SHA-256 capped to first 64 MB for instant preview responsiveness
    h = hashlib.sha256()
    is_pe = False
    try:
        with file_path.open("rb") as fh:
            head = fh.read(2)
            is_pe = head == b"MZ"
            h.update(head)
            read_total = len(head)
            while read_total < 64 * 1024 * 1024:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                read_total += len(chunk)
        sha = h.hexdigest()
    except OSError:
        sha = "unreadable"

    risks: list[str] = []
    # Double extension trick: e.g. invoice.pdf.exe
    stem_ext = Path(file_path.stem).suffix.lower()
    exec_exts = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi"}
    if ext in exec_exts and stem_ext in {".pdf", ".jpg", ".jpeg", ".png", ".doc", ".docx", ".txt", ".xlsx", ".mp4", ".zip"}:
        risks.append(f"double extension ({stem_ext}{ext})!")
    if ext in exec_exts and any(frag in path_low for frag in ("\\downloads\\", "\\temp\\", "\\tmp\\")):
        risks.append("executable inside Downloads/Temp")
    elif is_pe and ext not in {".exe", ".dll", ".sys", ".msi", ".pyd"}:
        risks.append("hidden Windows executable header (MZ)!")

    zip_entries: int | None = None
    if ext == ".zip":
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                zip_entries = len(zf.namelist())
        except Exception:
            zip_entries = None

    return {
        "name": name,
        "path": str(file_path),
        "ext": ext,
        "size": size,
        "mtime": stat.st_mtime,
        "sha256": sha,
        "is_pe": is_pe,
        "risks": risks,
        "zip_entries": zip_entries,
    }
