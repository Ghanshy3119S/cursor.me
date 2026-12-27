"""Explicit, reversible Windows Firewall lockdown controls for Tor & risky ports."""

from __future__ import annotations

import os
from dataclasses import dataclass

from .config import LOCKDOWN_RISKY_PORTS, LOCKDOWN_RULE_PREFIX, LOCKDOWN_TOR_PORTS
from .netinfo import is_admin, run_hidden_cmd


@dataclass(frozen=True)
class LockdownResult:
    ok: bool
    active: bool
    needs_admin: bool
    message: str


def _rule_names() -> list[str]:
    return [
        f"{LOCKDOWN_RULE_PREFIX}TOR_OUT",
        f"{LOCKDOWN_RULE_PREFIX}TOR_IN",
        f"{LOCKDOWN_RULE_PREFIX}RISKY_OUT_TCP",
        f"{LOCKDOWN_RULE_PREFIX}RISKY_IN_TCP",
        f"{LOCKDOWN_RULE_PREFIX}RISKY_OUT_UDP",
        f"{LOCKDOWN_RULE_PREFIX}RISKY_IN_UDP",
    ]


def get_lockdown_status() -> bool:
    """Return True if cursor.me firewall block rules are currently installed."""
    if os.name != "nt":
        return False
    out = run_hidden_cmd(
        ["netsh", "advfirewall", "firewall", "show", "rule", f"name={LOCKDOWN_RULE_PREFIX}TOR_OUT"],
        timeout=4.0,
    )
    return "Rule Name:" in out and f"{LOCKDOWN_RULE_PREFIX}TOR_OUT" in out


def _delete_rule(name: str) -> None:
    run_hidden_cmd(
        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
        timeout=5.0,
    )


def _add_block_rule(name: str, direction: str, protocol: str, ports_csv: str) -> bool:
    _delete_rule(name)
    out = run_hidden_cmd(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={name}",
            f"dir={direction}",
            "action=block",
            f"protocol={protocol}",
            f"remoteport={ports_csv}" if direction == "out" else f"localport={ports_csv}",
            "enable=yes",
            "profile=any",
        ],
        timeout=6.0,
    )
    return "ok." in out.lower()


def enable_lockdown() -> LockdownResult:
    """Block all unsolicited inbound connections, Tor ports, and risky backdoor ports safely.

    Keeps normal outbound browsing (DNS/HTTP/HTTPS) alive so your PC never loses internet.
    Requires Administrator privileges.
    """
    if os.name != "nt":
        return LockdownResult(False, False, False, "Windows Firewall lockdown is only supported on Windows.")
    if not is_admin():
        return LockdownResult(
            False,
            get_lockdown_status(),
            True,
            "Need Administrator privileges to apply firewall rules. Right-click launch_cursor_me_lockdown.bat -> Run as administrator.",
        )

    tor_csv = ",".join(str(p) for p in LOCKDOWN_TOR_PORTS)
    risky_csv = ",".join(str(p) for p in LOCKDOWN_RISKY_PORTS)

    # Tighten default Windows Firewall policy: block all unsolicited inbound ports across profiles
    run_hidden_cmd(
        ["netsh", "advfirewall", "set", "allprofiles", "state", "on"],
        timeout=5.0,
    )
    run_hidden_cmd(
        ["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"],
        timeout=5.0,
    )

    ok_flags = [
        _add_block_rule(f"{LOCKDOWN_RULE_PREFIX}TOR_OUT", "out", "TCP", tor_csv),
        _add_block_rule(f"{LOCKDOWN_RULE_PREFIX}TOR_IN", "in", "TCP", tor_csv),
        _add_block_rule(f"{LOCKDOWN_RULE_PREFIX}RISKY_OUT_TCP", "out", "TCP", risky_csv),
        _add_block_rule(f"{LOCKDOWN_RULE_PREFIX}RISKY_IN_TCP", "in", "TCP", risky_csv),
        _add_block_rule(f"{LOCKDOWN_RULE_PREFIX}RISKY_OUT_UDP", "out", "UDP", risky_csv),
        _add_block_rule(f"{LOCKDOWN_RULE_PREFIX}RISKY_IN_UDP", "in", "UDP", risky_csv),
    ]

    if all(ok_flags):
        return LockdownResult(
            True,
            True,
            False,
            f"Lockdown ON! Blocked unsolicited inbound ports, Tor ({tor_csv}), and risky ports ({risky_csv}). Normal browsing stays alive.",
        )
    return LockdownResult(
        False,
        get_lockdown_status(),
        False,
        "Some firewall rules could not be created. Check Windows Firewall service status.",
    )


def disable_lockdown() -> LockdownResult:
    """Remove all CURSORME_BLOCK_* Windows Firewall rules cleanly."""
    if os.name != "nt":
        return LockdownResult(False, False, False, "Windows Firewall lockdown is only supported on Windows.")
    if not is_admin():
        return LockdownResult(
            False,
            get_lockdown_status(),
            True,
            "Need Administrator privileges to remove firewall rules. Right-click launch_cursor_me_lockdown.bat -> Run as administrator.",
        )

    for name in _rule_names():
        _delete_rule(name)

    return LockdownResult(
        True,
        False,
        False,
        "Lockdown lifted! All CURSORME_BLOCK_* rules removed (Windows Firewall remains safely ON).",
    )
