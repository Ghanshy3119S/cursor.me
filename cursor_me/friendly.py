"""Plain-English translators so cursor.me's CMD view reads like a human wrote it."""

from __future__ import annotations

from dataclasses import dataclass

from .models import ConnectionRecord, LanDevice, ThreatLevel

_APP_NAMES: dict[str, str] = {
    "chrome.exe": "Google Chrome",
    "msedge.exe": "Microsoft Edge",
    "brave.exe": "Brave Browser",
    "firefox.exe": "Firefox",
    "opera.exe": "Opera Browser",
    "vivaldi.exe": "Vivaldi Browser",
    "arc.exe": "Arc Browser",
    "discord.exe": "Discord",
    "slack.exe": "Slack",
    "teams.exe": "Microsoft Teams",
    "ms-teams.exe": "Microsoft Teams",
    "telegram.exe": "Telegram",
    "whatsapp.exe": "WhatsApp",
    "spotify.exe": "Spotify",
    "steam.exe": "Steam",
    "steamwebhelper.exe": "Steam",
    "epicgameslauncher.exe": "Epic Games",
    "code.exe": "VS Code",
    "cursor.exe": "Cursor Editor",
    "onedrive.exe": "OneDrive",
    "dropbox.exe": "Dropbox",
    "googledrivefs.exe": "Google Drive",
    "svchost.exe": "Windows Services",
    "system": "Windows Core",
    "msedgewebview2.exe": "Windows Web App",
    "searchhost.exe": "Windows Search",
    "searchapp.exe": "Windows Search",
    "explorer.exe": "File Explorer",
    "python.exe": "Python Script",
    "pythonw.exe": "Python App",
    "node.exe": "Node.js",
    "curl.exe": "curl Downloader",
    "powershell.exe": "PowerShell",
    "pwsh.exe": "PowerShell",
    "antigravity.exe": "Antigravity",
    "language_server.exe": "AI Assistant",
    "language_server_windows_x64.exe": "AI Assistant",
    "language_server_windows_x64": "AI Assistant",
    "lsass.exe": "Windows Security",
    "wininit.exe": "Windows Startup",
    "spoolsv.exe": "Print Service",
    "smartscreen.exe": "Windows SmartScreen",
    "mpdefendercoreservice.exe": "Windows Defender",
    "msmpeng.exe": "Windows Defender",
}

_HOST_BRANDS: tuple[tuple[str, str], ...] = (
    ("1e100.net", "Google"),
    ("google", "Google"),
    ("youtube", "YouTube"),
    ("gstatic", "Google"),
    ("googleapis", "Google"),
    ("microsoft", "Microsoft"),
    ("msn.com", "Microsoft"),
    ("live.com", "Microsoft"),
    ("office", "Microsoft"),
    ("azure", "Microsoft Azure"),
    ("windowsupdate", "Windows Update"),
    ("cloudflare", "Cloudflare"),
    ("discord", "Discord"),
    ("github", "GitHub"),
    ("githubusercontent", "GitHub"),
    ("amazonaws", "Amazon Cloud"),
    ("cloudfront", "Amazon CDN"),
    ("akamai", "Akamai CDN"),
    ("fastly", "Fastly CDN"),
    ("spotify", "Spotify"),
    ("steampowered", "Steam"),
    ("steamcontent", "Steam"),
    ("valve", "Steam"),
    ("meta.", "Meta / Facebook"),
    ("facebook", "Facebook"),
    ("instagram", "Instagram"),
    ("whatsapp", "WhatsApp"),
    ("apple.com", "Apple"),
    ("icloud", "Apple iCloud"),
    ("reddit", "Reddit"),
    ("netflix", "Netflix"),
    ("twitch", "Twitch"),
    ("openai", "OpenAI"),
    ("anthropic", "Anthropic"),
)

_IP_HINTS: dict[str, str] = {
    "1.1.1.1": "Cloudflare DNS",
    "1.0.0.1": "Cloudflare DNS",
    "8.8.8.8": "Google DNS",
    "8.8.4.4": "Google DNS",
    "9.9.9.9": "Quad9 DNS",
}


def friendly_app_name(proc_name: str) -> str:
    """Turn raw exe filenames into clean human-readable app names."""
    if not proc_name:
        return "Unknown App"
    low = proc_name.strip().lower()
    if low in _APP_NAMES:
        return _APP_NAMES[low]
    if low.startswith("pid-"):
        return f"Hidden App ({proc_name})"
    base = proc_name[:-4] if low.endswith(".exe") else proc_name
    return base.replace("_", " ").replace("-", " ").title()


def friendly_destination(remote_host: str, remote_ip: str, service_label: str = "") -> str:
    """Convert noisy reverse-DNS hostnames/IPs into readable site or company labels."""
    if remote_ip in _IP_HINTS:
        return _IP_HINTS[remote_ip]

    host_low = (remote_host or "").lower().strip(".")
    if host_low:
        for needle, brand in _HOST_BRANDS:
            if needle in host_low:
                return brand
        parts = host_low.split(".")
        if len(parts) >= 2:
            short = ".".join(parts[-2:])
            # Skip ugly ISP/numeric tails
            if not any(ch.isdigit() for ch in short.split(".")[0][:3]):
                return short

    if service_label == "DNS":
        return "DNS Lookup"
    if remote_ip:
        return remote_ip
    return "Local"


def friendly_verdict(threat: ThreatLevel, active_alerts: int, crawling: bool) -> str:
    """Single plain-English headline telling the user immediately if they're safe."""
    if crawling:
        return "SCANNING YOUR WI-FI... Checking who else is connected right now."
    if threat == ThreatLevel.CHILL:
        return "ALL GOOD - Nothing sketchy spotted. Your Wi-Fi looks totally fine."
    if threat == ThreatLevel.SUS:
        n = f"{active_alerts} thing" if active_alerts == 1 else f"{active_alerts} things"
        return f"HEADS UP - {n} to glance at below. (Probably harmless, just checking!)"
    if threat == ThreatLevel.SPICY:
        return f"WEIRD ACTIVITY - cursor.me caught {active_alerts} suspicious event(s)! Look at the Alerts box."
    return "DANGER! POSSIBLE ATTACK - Check the Alerts panel before entering any passwords!"


def friendly_device_name(dev: LanDevice) -> str:
    if dev.label and dev.label not in ("You (This PC)", "Router / Gateway"):
        return dev.label
    if dev.is_self:
        return "This Computer (You)"
    if dev.is_gateway:
        return "Your Wi-Fi Router"
    if dev.hostname:
        return dev.hostname.split(".")[0]
    if dev.is_randomized_mac and dev.vendor in ("Private/Randomized MAC", "Unknown Vendor", "Unknown"):
        return "Phone/Laptop (Hidden ID)"
    if dev.vendor and dev.vendor not in ("Unknown", "Unknown Vendor"):
        return f"{dev.vendor} Device"
    return "Unknown Device"


def friendly_device_status(dev: LanDevice) -> tuple[str, str]:
    """Return (plain_label, style_key) for a Wi-Fi/LAN device."""
    if not dev.alive:
        return ("Offline", "muted")
    mapping = {
        "SPOOF_ALERT": ("FAKE ROUTER?!", "danger"),
        "NEW": ("NEW! Press T", "warn"),
        "GATEWAY": ("Router OK", "gold"),
        "SELF": ("You", "cyan"),
        "TRUSTED": ("Approved", "good"),
        "BASELINE": ("Known OK", "good"),
    }
    return mapping.get(dev.status, ("Seen", "muted"))


@dataclass
class AppSummary:
    app_name: str
    targets: str
    link_count: int
    safety_label: str
    safety_key: str  # good | warn | danger
    risk_score: int


def summarize_apps(connections: list[ConnectionRecord], max_apps: int = 8) -> list[AppSummary]:
    """Group raw external/flagged connections into easy-to-read per-app rows."""
    grouped: dict[str, dict] = {}
    for c in connections:
        if not (c.is_external or c.flag or c.direction == "INBOUND"):
            continue
        name = friendly_app_name(c.process_name)
        entry = grouped.setdefault(
            name,
            {"dests": [], "count": 0, "max_risk": 0, "flags": set(), "trusted": False},
        )
        entry["count"] += 1
        entry["max_risk"] = max(entry["max_risk"], c.risk_score)
        if c.flag:
            entry["flags"].add(c.flag)
        if c.trusted:
            entry["trusted"] = True
        dest = friendly_destination(c.remote_host, c.remote_ip, c.service_label)
        if dest and dest not in entry["dests"]:
            entry["dests"].append(dest)

    summaries: list[AppSummary] = []
    for name, info in grouped.items():
        risk = info["max_risk"]
        flags = info["flags"]
        if any(f.startswith(("PORT-", "OPEN-", "TEMP-EXE")) for f in flags) or risk >= 60:
            safety_label, safety_key = "SKETCHY!", "danger"
        elif "INBOUND" in flags or "NEW-PORT" in flags or risk >= 40:
            safety_label, safety_key = "Check it", "warn"
        else:
            safety_label, safety_key = "Safe", "good"

        dests = info["dests"]
        if not dests:
            target_text = "Listening locally"
        elif len(dests) <= 2:
            target_text = ", ".join(dests)
        else:
            target_text = f"{dests[0]}, {dests[1]} +{len(dests) - 2}"

        summaries.append(
            AppSummary(
                app_name=name,
                targets=target_text,
                link_count=info["count"],
                safety_label=safety_label,
                safety_key=safety_key,
                risk_score=risk,
            )
        )

    summaries.sort(key=lambda s: (-s.risk_score, -s.link_count, s.app_name.lower()))
    return summaries[:max_apps]


def friendly_alert_hint(kind: str) -> str:
    """Short plain-English suggestion telling the user what to do about an alert."""
    hints = {
        "new_lan_device": "If it's your phone/TV, press [T] to approve it.",
        "randomized_mac": "Modern phones hide their ID on Wi-Fi. Press [T] if yours.",
        "arp_spoof": "Restart your router and don't log into sensitive sites until checked.",
        "duplicate_mac": "Could be a Wi-Fi extender or spoofing. Check your router devices list.",
        "port_scan": "Something rapidly poked multiple ports. Keep Windows Firewall ON.",
        "suspicious_port": "If you didn't start a hacking/lab tool, close that app!",
        "new_listen_port": "An app opened a door for connections. Press [H] if you know what it is.",
        "risky_process": "An app in Downloads/Temp went online. Make sure you trust it!",
        "beacon": "An app keeps phoning the same address on a timer. Worth a quick look.",
        "dns_change": "Normal if you turned on a VPN; otherwise check Wi-Fi DNS settings.",
        "bandwidth_spike": "Big download/video call happening — or press [V] to see which app.",
        "inbound_external": "Someone outside your Wi-Fi reached your PC. Check Windows Firewall.",
        "tor_detected": "Tor activity spotted! Close Tor or press [L] (as Admin) to block Tor ports.",
        "bad_site": "Looks like a fake/scam page! Close that tab and don't enter any password.",
    }
    return hints.get(kind, "Press [H] to mark it handled once you've checked it.")
