"""Calm, crisp, zero-joke security status messages for cursor.me."""

from __future__ import annotations

_MESSAGES: dict[str, str] = {
    "startup": "monitoring active — local subnet and process traffic online",
    "crawl_start": "scanning {host} for active devices",
    "crawl_done": "subnet scan complete — {count} device(s) active",
    "heal": "cleared {count} alert(s)",
    "all_clear": "all quiet — zero open alerts",
    "lockdown_on": "firewall lockdown enabled (inbound, risky ports, tor blocked)",
    "lockdown_off": "firewall lockdown lifted",
    "new_lan_device": "new device on local network: {ip} ({vendor})",
    "randomized_mac": "new device with randomized MAC: {ip}",
    "arp_spoof": "gateway MAC changed for {ip} ({mac}) — inspect immediately",
    "duplicate_mac": "duplicate MAC detected on {ip} ({mac})",
    "dns_change": "DNS servers changed to {dns}",
    "port_scan": "multiple ports probed involving {ip} ({count} hits)",
    "tor_detected": "Tor process or port detected ({proc}:{port})",
    "creepy_tor": "Tor activity blocked or detected ({proc}:{port})",
    "creepy_bad_site": "potentially fraudulent site detected: {site}",
    "creepy_intruder": "suspicious remote activity from {ip}",
    "suspicious_port": "connection on high-risk port detected",
    "risky_path": "executable running from temporary or public folder",
    "bandwidth_spike": "unusual traffic spike: {mbps} Mbps",
    "beacon": "periodic outbound connection: {proc} -> {ip}:{port}",
    "new_listen_port": "new listening port {port} ({service}) by {proc}",
    "trust_device": "marked trusted: {ip} ({mac})",
    "mute_on": "desktop notifications muted",
    "mute_off": "desktop notifications enabled",
}


class StatusMessages:
    """Zero-joke operational status formatter."""

    def get(self, key: str, **kwargs) -> str:
        tpl = _MESSAGES.get(key, "monitoring active")
        try:
            return tpl.format(**kwargs) if kwargs else tpl
        except (KeyError, IndexError):
            return tpl

    def for_alert_kind(self, kind: str) -> str:
        return _MESSAGES.get(kind, "security event requires review")
