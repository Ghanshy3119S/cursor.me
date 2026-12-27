"""Plain-English, funny Rich live CMD dashboard for cursor.me."""

from __future__ import annotations

import os
import sys
import time
from datetime import datetime
from typing import Callable

from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .config import APP_NAME, COLORS
from .friendly import (
    friendly_alert_hint,
    friendly_app_name,
    friendly_destination,
    friendly_device_name,
    friendly_device_status,
    friendly_verdict,
    summarize_apps,
)
from .models import MonitorSnapshot, ThreatLevel

if os.name == "nt":
    import msvcrt

_SPARK_CHARS = " .:-=+*#%@"
_SPARK_BLOCKS = "▁▂▃▄▅▆▇█"

VIEW_NAMES = ("HOME", "WI-FI DEVICES", "ALERTS", "NERD VIEW")


def _supports_unicode_blocks() -> bool:
    enc = (getattr(sys.stdout, "encoding", "") or "").lower()
    return "utf" in enc


def sparkline(values: list[float], width: int = 16) -> str:
    if not values:
        return ""
    sample = values[-width:]
    peak = max(max(sample), 1.0)
    chars = _SPARK_BLOCKS if _supports_unicode_blocks() else _SPARK_CHARS
    max_idx = len(chars) - 1
    out = []
    for v in sample:
        idx = int(round((max(0.0, v) / peak) * max_idx))
        out.append(chars[max(0, min(max_idx, idx))])
    return "".join(out)


def _format_uptime(seconds: float) -> str:
    total = int(max(0, seconds))
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h {m:02d}m"
    if m:
        return f"{m}m {s:02d}s"
    return f"{s}s"


def _format_rate(kbps: float) -> str:
    if kbps >= 1024.0:
        return f"{kbps / 1024.0:.1f} MB/s"
    return f"{kbps:.0f} KB/s"


def _threat_style(level: ThreatLevel) -> str:
    return {
        ThreatLevel.CHILL: COLORS["green"],
        ThreatLevel.SUS: COLORS["gold"],
        ThreatLevel.SPICY: COLORS["orange"],
        ThreatLevel.MAXIMUM_EFFORT: COLORS["red_bright"],
    }[level]


def _severity_style(sev: str) -> str:
    return {
        "CRITICAL": f"bold {COLORS['red_bright']}",
        "HIGH": f"bold {COLORS['orange']}",
        "MEDIUM": f"bold {COLORS['gold']}",
        "LOW": COLORS["cyan"],
        "INFO": COLORS["muted"],
        "ACTION": COLORS["green"],
        "QUIP": COLORS["gold"],
    }.get(sev, COLORS["silver"])


def _status_style_from_key(key: str) -> str:
    return {
        "good": f"bold {COLORS['green']}",
        "warn": f"bold {COLORS['gold']}",
        "danger": f"bold {COLORS['red_bright']}",
        "gold": COLORS["gold"],
        "cyan": COLORS["cyan"],
        "muted": COLORS["muted"],
    }.get(key, COLORS["silver"])


def _shield_bar(hp: float, width: int = 10) -> Text:
    filled = int(round((max(0.0, min(100.0, hp)) / 100.0) * width))
    empty = width - filled
    full_ch = "█" if _supports_unicode_blocks() else "#"
    empty_ch = "░" if _supports_unicode_blocks() else "-"
    color = COLORS["green"] if hp >= 70 else COLORS["gold"] if hp >= 40 else COLORS["red_bright"]
    t = Text()
    t.append(full_ch * filled, style=f"bold {color}")
    t.append(empty_ch * empty, style=COLORS["muted"])
    t.append(f" {int(round(hp))}%", style=f"bold {color}")
    return t


class CursorMeTUI:
    """Clean, plain-English live terminal dashboard with a Nerd View tab when needed."""

    def __init__(
        self,
        get_snapshot: Callable[[], MonitorSnapshot],
        on_crawl: Callable[[], object],
        on_heal: Callable[[], object],
        on_trust: Callable[[], object],
        on_joke: Callable[[], str],
        on_toggle_mute: Callable[[], bool],
        on_hide_to_tray: Callable[[], None],
        on_quit: Callable[[], None],
        on_toggle_lockdown: Callable[[], object] | None = None,
        tray_enabled: bool = True,
    ) -> None:
        self._get_snapshot = get_snapshot
        self._on_crawl = on_crawl
        self._on_heal = on_heal
        self._on_trust = on_trust
        self._on_joke = on_joke
        self._on_toggle_mute = on_toggle_mute
        self._on_hide_to_tray = on_hide_to_tray
        self._on_quit = on_quit
        self._on_toggle_lockdown = on_toggle_lockdown
        self._tray_enabled = tray_enabled
        self._view_idx = 0
        self.console = Console()

    def _build_header(self, snap: MonitorSnapshot) -> Panel:
        t_style = _threat_style(snap.threat_level)
        ctx = snap.net_context
        live_wifi = len([d for d in snap.lan_devices if d.alive])
        apps_online = len(summarize_apps(snap.connections, max_apps=50))

        # Line 1: Brand + Page tabs + tiny status flags
        top = Text()
        top.append("DEAD", style=f"bold {COLORS['red']}")
        top.append("VERINE", style=f"bold {COLORS['gold']}")
        top.append("   |   ", style=COLORS["muted"])
        for i, name in enumerate(VIEW_NAMES):
            if i == self._view_idx:
                top.append(f" [{i + 1}] {name} ", style=f"bold black on {COLORS['gold']}")
            else:
                top.append(f" [{i + 1}] {name} ", style=COLORS["muted"])
        if snap.lockdown_active:
            top.append("   LOCKDOWN ON", style=f"bold {COLORS['red_bright']}")
        if snap.muted:
            top.append("   (Muted)", style=COLORS["orange"])

        # Line 2: Big unmistakable plain-English verdict
        verdict = Text()
        badge = "OK" if snap.threat_level == ThreatLevel.CHILL else "!!" if snap.threat_level == ThreatLevel.MAXIMUM_EFFORT else "!"
        verdict.append(f" {badge} ", style=f"bold black on {t_style}")
        verdict.append("  ")
        verdict.append(
            friendly_verdict(snap.threat_level, snap.active_alert_count, snap.crawling),
            style=f"bold {t_style}",
        )

        # Line 3: Everyday readable stats (NO cryptic acronyms)
        stats = Text()
        stats.append("Shield: ", style=COLORS["muted"])
        stats.append_text(_shield_bar(snap.healing_factor, width=10))
        stats.append("    Speed: ", style=COLORS["muted"])
        down_arrow = "↓" if _supports_unicode_blocks() else "D:"
        up_arrow = "↑" if _supports_unicode_blocks() else "U:"
        stats.append(f"{down_arrow} {_format_rate(snap.download_kbps)}", style=f"bold {COLORS['green']}")
        stats.append(f"  {up_arrow} {_format_rate(snap.upload_kbps)}", style=f"bold {COLORS['gold']}")
        stats.append("    Wi-Fi: ", style=COLORS["muted"])
        stats.append(f"{live_wifi} devices", style=f"bold {COLORS['silver']}")
        stats.append("    Apps Online: ", style=COLORS["muted"])
        stats.append(str(apps_online), style=f"bold {COLORS['cyan']}")
        stats.append("    Alerts: ", style=COLORS["muted"])
        alert_col = COLORS["red_bright"] if snap.active_alert_count else COLORS["green"]
        stats.append(str(snap.active_alert_count), style=f"bold {alert_col}")

        # Line 4: Quiet metadata line
        meta = Text()
        meta.append(f"This PC: {ctx.local_ip or 'finding...'}", style=COLORS["muted"])
        if ctx.gateway_ip:
            meta.append(f"  •  Router: {ctx.gateway_ip}", style=COLORS["muted"])
        meta.append(f"  •  Running: {_format_uptime(snap.uptime_s)}", style=COLORS["muted"])
        if snap.status_note:
            meta.append(f"  •  {snap.status_note}", style=COLORS["orange"])

        return Panel(
            Group(top, verdict, stats, meta),
            box=box.HEAVY,
            border_style=t_style if snap.threat_level != ThreatLevel.CHILL else COLORS["red"],
            padding=(0, 1),
        )

    def _build_apps_panel(self, snap: MonitorSnapshot, max_rows: int = 8) -> Panel:
        tbl = Table(box=box.SIMPLE, expand=True, padding=(0, 1), show_edge=False)
        tbl.add_column("App", style=f"bold {COLORS['silver']}", max_width=18, no_wrap=True)
        tbl.add_column("Talking To", style=COLORS["cyan"], no_wrap=True)
        tbl.add_column("#", style=COLORS["muted"], width=3, justify="right")
        tbl.add_column("Safe?", width=8, no_wrap=True)

        apps = summarize_apps(snap.connections, max_apps=max_rows)
        if not apps:
            tbl.add_row("[dim]No apps online yet...[/dim]", "", "", "")
        else:
            for app in apps:
                tbl.add_row(
                    app.app_name[:18],
                    app.targets[:24],
                    str(app.link_count),
                    Text(app.safety_label, style=_status_style_from_key(app.safety_key)),
                )

        return Panel(
            tbl,
            title=f"[bold {COLORS['gold']}]Apps Using Internet[/]",
            border_style=COLORS["gold_dim"],
            box=box.ROUNDED,
            padding=(0, 0),
        )

    def _build_wifi_panel(self, snap: MonitorSnapshot, max_rows: int = 8, detailed: bool = False) -> Panel:
        tbl = Table(box=box.SIMPLE, expand=True, padding=(0, 1), show_edge=False)
        tbl.add_column("Device", style=f"bold {COLORS['silver']}", min_width=16, no_wrap=True)
        tbl.add_column("IP", style=COLORS["muted"], width=13, no_wrap=True)
        if detailed:
            tbl.add_column("Device ID (MAC)", style=COLORS["muted"], width=17, no_wrap=True)
            tbl.add_column("Last Seen", style=COLORS["muted"], width=8, no_wrap=True)
        tbl.add_column("Status", width=12, no_wrap=True)

        devs = snap.lan_devices[:max_rows]
        if not devs:
            empty = ["[dim]Press [C] to scan[/dim]", "", ""]
            if detailed:
                empty = ["[dim]Press [C] to scan[/dim]", "", "", "", ""]
            tbl.add_row(*empty)
        else:
            for d in devs:
                label, style_key = friendly_device_status(d)
                row = [friendly_device_name(d)[:22], d.ip]
                if detailed:
                    row.extend([d.mac, datetime.fromtimestamp(d.last_seen).strftime("%H:%M:%S")])
                row.append(Text(label, style=_status_style_from_key(style_key)))
                tbl.add_row(*row)

        subtitle = "[dim]Press [C] to scan Wi-Fi[/dim]" if not snap.crawling else "[cyan]Scanning Wi-Fi...[/cyan]"
        return Panel(
            tbl,
            title=f"[bold {COLORS['red']}]Who Is On My Wi-Fi?[/]",
            subtitle=subtitle,
            border_style=COLORS["red_dark"],
            box=box.ROUNDED,
            padding=(0, 0),
        )

    def _build_home_alerts_and_jokes(self, snap: MonitorSnapshot) -> Panel:
        active = [a for a in snap.alerts if not a.acknowledged]
        lines: list[Text | Panel] = []

        if active:
            top_alert = active[0]
            a_text = Text()
            sim = "[FAKE DEMO] " if top_alert.simulated else ""
            a_text.append(f"ALERT: {sim}{top_alert.title}\n", style=_severity_style(top_alert.severity.value))
            a_text.append(f"What to do: {friendly_alert_hint(top_alert.kind)}\n", style=f"bold {COLORS['silver']}")
            a_text.append(f"cursor.me: \"{top_alert.quip}\"", style=f"italic {COLORS['gold']}")
            lines.append(a_text)
            if len(active) > 1:
                more = Text(f"(+{len(active) - 1} more alert(s) — press [3] for the Alerts page, or [H] to clear all)", style=COLORS["muted"])
                lines.append(more)
        else:
            # Show cursor.me's latest joke + recent few human-readable events
            shown = 0
            for item in snap.feed:
                if shown >= 5:
                    break
                ts = datetime.fromtimestamp(item.timestamp).strftime("%H:%M")
                t = Text()
                t.append(f"{ts}  ", style=COLORS["muted"])
                if item.category == "QUIP":
                    t.append("cursor.me: ", style=f"bold {COLORS['gold']}")
                    t.append(item.message, style=COLORS["silver"])
                elif item.category == "ACTION":
                    t.append("DONE: ", style=f"bold {COLORS['green']}")
                    t.append(item.message, style=COLORS["silver"])
                else:
                    t.append(f"{item.tag}: ", style=_severity_style(item.category))
                    t.append(item.message, style=COLORS["silver"])
                lines.append(t)
                shown += 1

        if not lines:
            lines.append(Text("Warming up... sharpening claws and checking your Wi-Fi.", style=COLORS["gold"]))

        title = (
            f"[bold {COLORS['red_bright']}]! Needs Attention ({len(active)}) ![/]"
            if active
            else f"[bold {COLORS['gold']}]cursor.me Live Commentary (Press [R] for a joke!)[/]"
        )
        return Panel(
            Group(*lines),
            title=title,
            border_style=COLORS["red_bright"] if active else COLORS["red"],
            box=box.ROUNDED,
            padding=(0, 1),
        )

    def _build_alerts_page(self, snap: MonitorSnapshot, max_rows: int = 14) -> Panel:
        tbl = Table(box=box.SIMPLE_HEAD, expand=True, padding=(0, 1), show_edge=False)
        tbl.add_column("Time", style=COLORS["muted"], width=8, no_wrap=True)
        tbl.add_column("Level", width=9, no_wrap=True)
        tbl.add_column("What Happened & What To Do", style=COLORS["silver"])
        tbl.add_column("Status", width=8, no_wrap=True)

        alerts = snap.alerts[:max_rows]
        if not alerts:
            tbl.add_row(
                "--:--:--",
                Text("ALL GOOD", style=COLORS["green"]),
                "Nothing suspicious has happened! Press [C] to scan Wi-Fi or [R] for a joke.",
                "Clean",
            )
        else:
            for a in alerts:
                ts = datetime.fromtimestamp(a.timestamp).strftime("%H:%M:%S")
                lvl_map = {
                    "CRITICAL": "DANGER",
                    "HIGH": "HIGH",
                    "MEDIUM": "WARN",
                    "LOW": "INFO",
                    "INFO": "NOTE",
                }
                sim = "[FAKE DEMO] " if a.simulated and "[SIM]" not in a.title else ""
                hint = friendly_alert_hint(a.kind)
                msg = (
                    f"[bold]{sim}{a.title}[/bold]\n"
                    f"[dim]What to do: {hint}[/dim]\n"
                    f"[{COLORS['gold']}]\"{a.quip}\"[/]"
                )
                state = (
                    Text("Cleared", style=COLORS["green"])
                    if a.acknowledged
                    else Text("Active", style=f"bold {COLORS['red_bright']}")
                )
                tbl.add_row(
                    ts,
                    Text(lvl_map.get(a.severity.value, a.severity.value), style=_severity_style(a.severity.value)),
                    msg,
                    state,
                )

        return Panel(
            tbl,
            title=f"[bold {COLORS['red_bright']}]Alerts History (Press [H] to clear all)[/]",
            border_style=COLORS["red"],
            box=box.ROUNDED,
        )

    def _build_nerd_view(self, snap: MonitorSnapshot, max_rows: int = 24) -> Panel:
        tbl = Table(box=box.SIMPLE_HEAD, expand=True, padding=(0, 1), show_edge=False)
        tbl.add_column("App", style=COLORS["silver"], max_width=18, no_wrap=True)
        tbl.add_column("PID", style=COLORS["muted"], width=6, justify="right")
        tbl.add_column("Type", style=COLORS["muted"], width=4)
        tbl.add_column("Direction", width=8, no_wrap=True)
        tbl.add_column("Talking To", style=COLORS["cyan"], no_wrap=True)
        tbl.add_column("Service", style=COLORS["muted"], max_width=12, no_wrap=True)
        tbl.add_column("Flag", width=9, no_wrap=True)

        rows = snap.connections[:max_rows]
        if not rows:
            tbl.add_row("[dim]Watching raw sockets...[/dim]", "", "", "", "", "", "")
        else:
            for c in rows:
                dest = friendly_destination(c.remote_host, c.remote_ip, c.service_label)
                endpoint = f"{dest}:{c.remote_port}" if c.remote_ip else f"port {c.local_port}"
                flag_txt = c.flag or ("Internet" if c.is_external else c.status[:8])
                flag_style = (
                    f"bold {COLORS['red_bright']}"
                    if c.flag and c.flag != "TRUSTED"
                    else COLORS["green"]
                    if c.flag == "TRUSTED"
                    else COLORS["muted"]
                )
                tbl.add_row(
                    friendly_app_name(c.process_name)[:18],
                    str(c.pid),
                    c.proto,
                    c.direction.title(),
                    endpoint[:28],
                    c.service_label[:12],
                    Text(flag_txt[:9], style=flag_style),
                )

        subtitle = f"[dim]{snap.total_connections} total sockets • {snap.external_connections} internet • {snap.listening_count} listening[/dim]"
        return Panel(
            tbl,
            title=f"[bold {COLORS['gold']}]Raw Connections (Nerd View)[/]",
            subtitle=subtitle,
            border_style=COLORS["gold_dim"],
            box=box.ROUNDED,
        )

    def _build_footer(self) -> Panel:
        t = Text(justify="center")
        items = [
            ("V", "Page"),
            ("C", "Scan"),
            ("H", "Clear"),
            ("T", "Approve"),
            ("L", "Lockdown"),
            ("R", "Joke"),
            ("M", "Mute"),
        ]
        if self._tray_enabled:
            items.append(("B", "Tray"))
        items.append(("Q", "Quit"))
        for i, (key, desc) in enumerate(items):
            if i:
                t.append("  ", style=COLORS["muted"])
            t.append(f"[{key}]", style=f"bold {COLORS['gold']}")
            t.append(f" {desc}", style=COLORS["silver"])
        return Panel(Align.center(t), box=box.ROUNDED, border_style=COLORS["muted"], padding=(0, 1))

    def render(self, snap: MonitorSnapshot) -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=6),
            Layout(name="body", ratio=1),
            Layout(name="footer", size=3),
        )
        layout["header"].update(self._build_header(snap))
        layout["footer"].update(self._build_footer())

        if self._view_idx == 0:
            layout["body"].split_column(
                Layout(name="top_row", ratio=3),
                Layout(name="bottom", ratio=2, minimum_size=7),
            )
            layout["top_row"].split_row(
                Layout(name="apps", ratio=11),
                Layout(name="wifi", ratio=10),
            )
            layout["apps"].update(self._build_apps_panel(snap, max_rows=8))
            layout["wifi"].update(self._build_wifi_panel(snap, max_rows=8, detailed=False))
            layout["bottom"].update(self._build_home_alerts_and_jokes(snap))
        elif self._view_idx == 1:
            layout["body"].update(self._build_wifi_panel(snap, max_rows=22, detailed=True))
        elif self._view_idx == 2:
            layout["body"].update(self._build_alerts_page(snap, max_rows=14))
        else:
            layout["body"].update(self._build_nerd_view(snap, max_rows=24))

        return layout

    def _handle_key(self, ch: str) -> bool:
        key = ch.lower()
        if key == "q":
            self._on_quit()
            return False
        if key == "v":
            self._view_idx = (self._view_idx + 1) % len(VIEW_NAMES)
        elif key in ("1", "2", "3", "4"):
            self._view_idx = int(key) - 1
        elif key == "c":
            self._on_crawl()
        elif key == "h":
            self._on_heal()
        elif key == "t":
            self._on_trust()
        elif key == "r":
            self._on_joke()
        elif key == "m":
            self._on_toggle_mute()
        elif key == "l" and self._on_toggle_lockdown is not None:
            self._on_toggle_lockdown()
        elif key == "b" and self._tray_enabled:
            self._on_hide_to_tray()
        return True

    def run(
        self,
        stop_flag: Callable[[], bool],
        is_visible: Callable[[], bool] | None = None,
    ) -> None:
        with Live(
            self.render(self._get_snapshot()),
            console=self.console,
            screen=True,
            refresh_per_second=4,
            transient=False,
        ) as live:
            while not stop_flag():
                if is_visible is not None and not is_visible():
                    time.sleep(0.35)
                    continue
                if os.name == "nt":
                    while msvcrt.kbhit():
                        try:
                            ch = msvcrt.getwch()
                        except Exception:
                            break
                        if ch in ("\x00", "\xe0"):
                            if msvcrt.kbhit():
                                msvcrt.getwch()
                            continue
                        if not self._handle_key(ch):
                            return
                live.update(self.render(self._get_snapshot()))
                time.sleep(0.25)
