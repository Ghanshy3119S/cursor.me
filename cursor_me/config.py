"""Configuration, theme constants, and port/process intelligence for cursor.me."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "cursor.me"
APP_TAGLINE = "Living Cursor Security & Direct Traffic Control"
APP_VERSION = "1.0.0-beta.1"
APP_CHANNEL = "early-beta"
APP_PUBLISHER = "ghanshyamnishad.me"
APP_COPYRIGHT = "© 2026 ghanshyamnishad.me. All rights reserved."
APP_WEBSITE = "https://ghanshyamnishad.me/tools/cursor.me"
GITHUB_REPO = os.environ.get("CURSOR_ME_GITHUB_REPO", "Ghanshy3119S/cursor.me").strip() or "Ghanshy3119S/cursor.me"
APP_GITHUB_URL = f"https://github.com/{GITHUB_REPO}"
APP_UPDATE_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"


def _resolve_runtime_root() -> Path:
    """Store user data in %LOCALAPPDATA%\\cursor.me when running as installed EXE."""
    if getattr(sys, "frozen", False):
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "cursor.me"
    return Path(__file__).resolve().parent.parent


def _resolve_bundle_dir() -> Path:
    """Locate bundled web_ui/ and icon assets whether frozen (PyInstaller) or dev."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(getattr(sys, "_MEIPASS")) / "cursor_me"
    return Path(__file__).resolve().parent


ROOT_DIR = _resolve_runtime_root()
BUNDLE_DIR = _resolve_bundle_dir()
DATA_DIR = ROOT_DIR / "data"
LOGS_DIR = ROOT_DIR / "logs"
CURSORS_DIR = DATA_DIR / "cursors"
STATE_FILE = DATA_DIR / "state.json"
LOG_FILE = LOGS_DIR / "cursor_me.jsonl"

COLORS = {
    "red": "#FB7185",
    "red_bright": "#F43F5E",
    "red_dark": "#4C1D24",
    "gold": "#F5C518",
    "gold_dim": "#B89412",
    "silver": "#E2E8F0",
    "muted": "#6B7280",
    "green": "#34D399",
    "orange": "#FB923C",
    "cyan": "#93C5FD",
    "panel_bg": "#07080C",
}

# Monitoring cadence (seconds)
POLL_INTERVAL_S = 1.5
ARP_POLL_INTERVAL_S = 15.0
NETINFO_POLL_INTERVAL_S = 30.0
BASELINE_GRACE_S = 5.0
TOAST_COOLDOWN_S = 25.0
DNS_CACHE_TTL_S = 300.0
LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 MB

# Detection thresholds
SCAN_WINDOW_S = 10.0
SCAN_DISTINCT_PORTS_THRESHOLD = 10
SCAN_INBOUND_DISTINCT_PORTS_THRESHOLD = 6

BANDWIDTH_HISTORY_LEN = 36
BANDWIDTH_SPIKE_MIN_KBPS = 4096.0
BANDWIDTH_SPIKE_MULTIPLIER = 4.5
BANDWIDTH_WARMUP_SAMPLES = 12
BANDWIDTH_ALERT_COOLDOWN_S = 60.0

BEACON_MIN_SAMPLES = 6
BEACON_MAX_GAP_S = 180.0
BEACON_MIN_GAP_S = 4.0
BEACON_MAX_CV = 0.16

HEAL_RATE_PER_TICK = 2.0
ALERT_DEDUP_WINDOW_S = 120.0
MAX_FEED_ITEMS = 60
MAX_ALERTS_KEPT = 100

HIGH_RISK_PORTS: dict[int, str] = {
    23: "Telnet (plaintext)",
    1337: "Backdoor port 1337",
    4444: "Reverse shell port 4444",
    5555: "ADB remote debug",
    6666: "IRC / botnet port",
    6667: "IRC plaintext",
    6697: "IRC TLS",
    12345: "Legacy trojan port",
    27374: "Legacy trojan port",
    31337: "Backdoor port 31337",
}

TOR_PORTS: dict[int, str] = {
    9001: "Tor Relay (ORPort)",
    9030: "Tor Directory",
    9050: "Tor SOCKS Proxy",
    9051: "Tor Control Port",
    9150: "Tor Browser SOCKS",
}

TOR_PROCESSES: set[str] = {
    "tor.exe",
    "obfs4proxy.exe",
    "snowflake-client.exe",
    "lyrebird.exe",
}

LOCKDOWN_RULE_PREFIX = "CURSORME_BLOCK_"
LOCKDOWN_RISKY_PORTS: list[int] = sorted(HIGH_RISK_PORTS.keys())
LOCKDOWN_TOR_PORTS: list[int] = sorted(TOR_PORTS.keys())

OVERLAY_DURATION_S = 5.5
OVERLAY_COOLDOWN_S = 14.0
WINDOW_POLL_INTERVAL_S = 2.0

NOTABLE_PORTS: dict[int, str] = {
    21: "FTP (plaintext)",
    22: "SSH",
    135: "Windows RPC",
    137: "NetBIOS-NS",
    139: "NetBIOS-SSN",
    445: "SMB File Share",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP Remote Desktop",
    5432: "PostgreSQL",
    5900: "VNC Remote Desktop",
    6379: "Redis",
    8080: "Alt HTTP",
    8443: "Alt HTTPS",
    9001: "Relay / Alt Port",
    27017: "MongoDB",
}

KNOWN_SERVICES: dict[int, str] = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 135: "RPC",
    137: "NetBIOS", 138: "NetBIOS", 139: "SMB", 143: "IMAP", 161: "SNMP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 554: "RTSP", 587: "SMTP", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 1900: "SSDP", 3306: "MySQL", 3389: "RDP",
    3478: "STUN", 5000: "HTTP-Dev", 5173: "Vite", 5222: "XMPP", 5228: "GooglePush",
    5353: "mDNS", 5355: "LLMNR", 5432: "Postgres", 5555: "ADB", 5900: "VNC",
    6379: "Redis", 6881: "BitTorrent", 7680: "WinDO", 8000: "HTTP-Dev", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 9000: "Alt-Svc", 9001: "Alt-9001", 19302: "WebRTC",
    27015: "Steam", 27017: "MongoDB", 27036: "SteamLAN",
}

RISKY_PATH_FRAGMENTS: tuple[str, ...] = (
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
    "\\perflogs\\",
)

CHATTY_COMMON_PROCS: set[str] = {
    "chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "opera.exe",
    "vivaldi.exe", "arc.exe", "discord.exe", "slack.exe", "teams.exe",
    "ms-teams.exe", "telegram.exe", "whatsapp.exe", "spotify.exe",
    "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe", "code.exe",
    "cursor.exe", "onedrive.exe", "dropbox.exe", "googledrivefs.exe",
    "svchost.exe", "system", "msedgewebview2.exe", "searchapp.exe",
    "searchhost.exe", "backgroundtaskhost.exe", "startmenuexperiencehost.exe",
    "widgets.exe", "explorer.exe", "language_server_windows_x64.exe",
    "antigravity.exe",
}
