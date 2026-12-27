"""Safe, reversible Auto-Solve Defense Engine for unintentional real threats.

Strict guardrails:
- NEVER mutates firewall/hosts on `[SIM]` drill events (only logs what it would do).
- NEVER blocks major safe domains, localhost, or private IPs.
- All hosts blocks live inside tagged `# >>> CURSORME-AUTOBLOCK >>>` markers and can be
  cleared in 1 click from Powers.
- Uses per-action cooldowns so it never thrashes system commands.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlparse

from .lockdown import enable_lockdown, get_lockdown_status
from .netinfo import is_admin
from .powers import flush_dns_cache, set_hosts_block

_AUTOBLOCK_TAG = "AUTOBLOCK"
_HOSTS_PATH = r"C:\Windows\System32\drivers\etc\hosts"
_START_MARK = "# >>> CURSORME-AUTOBLOCK >>>"
_END_MARK = "# <<< CURSORME-AUTOBLOCK <<<"

_SAFE_ALLOWLIST = {
    "localhost", "google.com", "youtube.com", "github.com", "microsoft.com",
    "windows.com", "cloudflare.com", "apple.com", "amazon.com", "openai.com",
    "reddit.com", "wikipedia.org", "brave.com", "mozilla.org", "discord.com",
    "spotify.com", "instagram.com", "whatsapp.com", "x.com", "twitter.com",
}


@dataclass(frozen=True)
class AutoSolveOutcome:
    acted: bool
    summary: str
    whisper: str
    kind: str  # "lockdown" | "domain_block" | "dns_flush" | "sim" | "skip"


def _extract_clean_domain(text: str) -> str:
    raw = (text or "").strip().lower()
    if not raw:
        return ""
    candidate = raw
    if "://" in raw:
        try:
            candidate = (urlparse(raw).hostname or "").lower()
        except ValueError:
            return ""
    else:
        for tok in raw.replace("/", " ").split():
            if "." in tok and not tok.endswith("."):
                candidate = tok.strip("<>\"'(),;:")
                break
    candidate = candidate.removeprefix("www.").strip(".")
    if not candidate or "." not in candidate:
        return ""
    if candidate.endswith((".example", ".local", ".invalid", ".test")):
        return ""
    try:
        ipaddress.ip_address(candidate)
        return ""
    except ValueError:
        pass
    if candidate in _SAFE_ALLOWLIST or any(candidate.endswith("." + s) for s in _SAFE_ALLOWLIST):
        return ""
    # Basic RFC label sanity check so we never inject junk into hosts
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789.-")
    if not all(ch in allowed for ch in candidate) or len(candidate) > 120:
        return ""
    return candidate


def read_autoblocked_domains() -> list[str]:
    """Read domains currently inside the tagged CURSORME-AUTOBLOCK hosts block."""
    try:
        with open(_HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
            txt = f.read()
    except OSError:
        return []
    if _START_MARK not in txt or _END_MARK not in txt:
        return []
    block = txt.split(_START_MARK, 1)[1].split(_END_MARK, 1)[0]
    domains: list[str] = []
    for line in block.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
            d = parts[1].lower()
            if d not in domains:
                domains.append(d)
    return domains


def add_autoblock_domain(domain: str) -> tuple[bool, str]:
    clean = _extract_clean_domain(domain)
    if not clean:
        return False, "skipped (safe or non-domain)"
    if not is_admin():
        return False, "need admin perms to auto-block domain"
    existing = read_autoblocked_domains()
    if clean in existing:
        return True, f"already blocked: {clean}"
    updated = sorted(set(existing + [clean]))[-60:]  # cap cleanly at 60 domains
    res = set_hosts_block(_AUTOBLOCK_TAG, updated, True)
    if res.ok:
        flush_dns_cache()
        return True, f"auto-blocked {clean}"
    return False, res.message


def clear_autoblocked_domains() -> tuple[bool, str]:
    if not is_admin():
        return False, "need admin perms to clear auto-blocks"
    res = set_hosts_block(_AUTOBLOCK_TAG, [], False)
    if res.ok:
        flush_dns_cache()
        return True, "cleared all auto-blocked domains"
    return False, res.message


class AutoSolver:
    """Applies safe, reversible automatic mitigations for unintentional real threats."""

    def __init__(self, cooldown_s: float = 25.0) -> None:
        self._lock = threading.Lock()
        self._cooldown_s = cooldown_s
        self._last_ts: dict[str, float] = {}

    def _can_run(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            prev = self._last_ts.get(key, 0.0)
            if (now - prev) < self._cooldown_s:
                return False
            self._last_ts[key] = now
            return True

    def handle_alert(
        self,
        kind: str,
        severity_name: str,
        title: str,
        details: str,
        simulated: bool,
        enabled: bool,
    ) -> AutoSolveOutcome:
        if not enabled:
            return AutoSolveOutcome(False, "auto-solve paused", "", "skip")

        # Never modify firewall or hosts during [SIM] drills!
        if simulated:
            if kind in ("tor_detected", "port_scan", "arp_spoof"):
                return AutoSolveOutcome(False, f"[sim] would auto-lockdown firewall on {kind}", "", "sim")
            if kind == "bad_site":
                return AutoSolveOutcome(False, "[sim] would auto-block phishing domain in hosts", "", "sim")
            return AutoSolveOutcome(False, "[sim] alert logged (no system change)", "", "sim")

        # 1. Critical real network threats -> auto-seal reversible Windows Firewall lockdown
        if kind in ("tor_detected", "port_scan", "arp_spoof") or severity_name == "CRITICAL":
            if not self._can_run("lockdown"):
                return AutoSolveOutcome(False, "lockdown cooldown active", "", "skip")
            if get_lockdown_status():
                return AutoSolveOutcome(True, "firewall lockdown already sealed", "auto · already sealed", "lockdown")
            if not is_admin():
                return AutoSolveOutcome(False, "need admin perms to auto-lockdown", "auto-solve · need admin", "skip")
            res = enable_lockdown()
            if res.ok:
                return AutoSolveOutcome(True, f"auto-solved: firewall lockdown enabled ({kind})", "auto-solved · sealed!", "lockdown")
            return AutoSolveOutcome(False, f"auto-lockdown failed: {res.message}", "auto-lockdown failed", "skip")

        # 2. Real unintentional phishing/bad site -> reversible hosts autoblock + DNS flush
        if kind == "bad_site":
            dom = _extract_clean_domain(title) or _extract_clean_domain(details)
            if not dom or not self._can_run(f"dom:{dom}"):
                return AutoSolveOutcome(False, "no blockable domain or cooldown", "", "skip")
            ok, msg = add_autoblock_domain(dom)
            if ok:
                return AutoSolveOutcome(True, f"auto-solved: {msg}", f"blocked · {dom[:18]}", "domain_block")
            return AutoSolveOutcome(False, msg, "need admin to block", "skip")

        return AutoSolveOutcome(False, "monitored (no auto-change needed)", "", "skip")

    def handle_bad_link_text(self, text: str, enabled: bool) -> AutoSolveOutcome:
        """Auto-block a real phishing domain caught on drag-select / Ctrl+C (never .example)."""
        if not enabled:
            return AutoSolveOutcome(False, "auto-solve paused", "", "skip")
        dom = _extract_clean_domain(text)
        if not dom:
            return AutoSolveOutcome(False, "non-blockable or safe domain", "", "skip")
        if not self._can_run(f"dom:{dom}"):
            return AutoSolveOutcome(False, "cooldown", "", "skip")
        ok, msg = add_autoblock_domain(dom)
        if ok:
            return AutoSolveOutcome(True, f"auto-solved: {msg}", f"blocked · {dom[:18]}", "domain_block")
        return AutoSolveOutcome(False, msg, "", "skip")
