"""Main orchestrator for cursor.me Studio App (Windows Admin-ready Living Cursor Guardian)."""

from __future__ import annotations

import argparse
import ctypes
import os
import sys
import threading
import time
from pathlib import Path

import psutil
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .alert_inspector import AlertInspector
from .auto_solve import AutoSolver, clear_autoblocked_domains, read_autoblocked_domains
from .clipboard_vault import ClipboardDialog, ClipboardVault
from .config import APP_NAME, APP_TAGLINE, APP_VERSION, COLORS, POLL_INTERVAL_S
from .cursor_skin import (
    CURSOR_DANGER,
    CURSOR_GOOD,
    CURSOR_HEALING,
    CURSOR_IDLE_NET,
    CURSOR_LOCKDOWN,
    CURSOR_OFFLINE,
    CURSOR_SCANNING,
    CursorController,
    is_browser_foreground_app,
    is_network_foreground_app,
)
from .cursor_whisper import (
    GLYPH_OK,
    GLYPH_ROUTER,
    GLYPH_SCAN,
    GLYPH_TOR,
    GLYPH_WARN,
    CursorWhisper,
)
from .downloads_watch import DownloadsSentinel
from .licensing import LicenseStore
from .firewall_rules import (
    add_firewall_rule,
    clear_all_custom_rules,
    list_all_rules,
    remove_rule,
)
from .friendly import friendly_app_name
from .gui_app import CursorMeDesktopApp
from .idle_power import MODE_QUIET, MODE_SLEEP, get_idle_seconds, get_power_mode
from .link_tools import (
    clean_tracking_url,
    extract_first_url,
    is_shortener_url,
    set_clipboard_text,
    unmask_short_url,
)
from .icon import (
    STATE_CHILL,
    STATE_CRAWLING,
    STATE_HEALING,
    STATE_MAX,
    STATE_SPICY,
    STATE_SUS,
    get_animation_spec,
    render_animation_frames,
    render_cursor_me_icon,
)
from .lockdown import disable_lockdown, enable_lockdown, get_lockdown_status
from .models import ThreatLevel
from .monitor import CursorMeMonitor
from .native_window import NativeWebViewWindow, is_native_webview_available
from .overlay import render_overlay_preview
from .powers import (
    AD_BLOCK_DOMAINS,
    ADULT_BLOCK_DOMAINS,
    DNS_PRESETS,
    apply_dns_preset,
    flush_dns_cache,
    get_active_interface_name,
    get_clipboard_text,
    get_current_dns_preset,
    install_context_menu,
    is_context_menu_installed,
    read_hosts_status,
    remove_context_menu,
    scan_text_safety,
    set_hosts_block,
)
from .quick_preview import run_quick_preview
from .selection_watch import (
    WarmUiaReader,
    classify_auto_selection,
    get_clipboard_seq_num,
    read_uia_selection,
)
from .singleton import (
    SingleInstanceLock,
    clear_instance_info,
    compute_code_signature,
    read_instance_info,
    request_existing_instance_quit,
    spawn_reloaded_process,
    validate_python_sources,
    write_instance_info,
)
from .spotlight import SpotlightLauncher
from .state import ensure_runtime_dirs
from .studio_server import StudioServer, launch_studio_window
from .tray import CursorMeTray, hide_console, is_console_visible, set_console_title, show_console
from .tui import CursorMeTUI
from .wheel_clip import WHEEL_TRIGGER_LABELS, WheelClipboardCycler
from .window_watch import classify_window_title, get_active_window_info


def _enable_dpi_awareness() -> None:
    """Enable true native-resolution rendering + clean Windows taskbar AppID."""
    if os.name == "nt":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("cursor.me.guardian")
        except Exception:
            pass
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)  # Per-monitor DPI aware
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


def _force_utf8_console() -> None:
    if os.name == "nt":
        for stream_name in ("stdout", "stderr"):
            stream = getattr(sys, stream_name, None)
            if stream and hasattr(stream, "reconfigure"):
                try:
                    stream.reconfigure(encoding="utf-8", errors="replace")
                except Exception:
                    pass


_PROC_NAME_CACHE: dict[int, tuple[float, str]] = {}


def _get_foreground_pid_and_proc() -> tuple[int, str, str]:
    if os.name != "nt":
        return 0, "", ""
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return 0, "", ""
        pid_c = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_c))
        pid = int(pid_c.value or 0)
        proc_name = ""
        if pid:
            now = time.monotonic()
            cached = _PROC_NAME_CACHE.get(pid)
            if cached and (now - cached[0]) < 5.0:
                proc_name = cached[1]
            else:
                try:
                    proc_name = psutil.Process(pid).name() or ""
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    proc_name = ""
                if len(_PROC_NAME_CACHE) > 256:
                    _PROC_NAME_CACHE.clear()
                _PROC_NAME_CACHE[pid] = (now, proc_name)
        title, _ = get_active_window_info()
        return pid, proc_name, title
    except Exception:
        return 0, "", ""


def run_check(crawl: bool = False) -> int:
    console = Console()
    ensure_runtime_dirs()
    monitor = CursorMeMonitor(enable_dns=False, enable_window_watch=False)
    try:
        snap = monitor.poll_once()
        if crawl:
            monitor.trigger_lan_crawl()
            deadline = time.time() + 12.0
            while time.time() < deadline:
                time.sleep(0.5)
                snap = monitor.get_snapshot()
                if not snap.crawling:
                    break
            snap = monitor.poll_once()

        ctx = snap.net_context
        header = (
            f"[bold {COLORS['cyan']}]cursor.me[/] v{APP_VERSION} — Self-Check OK\n"
            f"Adapter: {ctx.adapter_name} | IP: {ctx.local_ip} | GW: {ctx.gateway_ip} ({ctx.gateway_mac or 'pending'}) | "
            f"DNS: {', '.join(ctx.dns_servers) or '-'}\n"
            f"Connections: {snap.total_connections} total, {snap.external_connections} external, "
            f"{snap.listening_count} listening | LAN devices: {len(snap.lan_devices)}\n"
            f"Threat: [{COLORS['green']}]{snap.threat_level.value}[/] | Shield: {int(round(snap.healing_factor))}% | "
            f"Admin: {'Yes' if snap.elevated_admin else 'No (User Mode)'}"
        )
        console.print(Panel(header, title=APP_TAGLINE, border_style=COLORS["gold"]))
        tbl = Table(title="Sample LAN Devices", border_style=COLORS["red_dark"])
        tbl.add_column("IP")
        tbl.add_column("MAC")
        tbl.add_column("Vendor / Label")
        tbl.add_column("Status")
        for dev in snap.lan_devices[:12]:
            tbl.add_row(dev.ip, dev.mac, dev.display_name, dev.status)
        console.print(tbl)
        return 0
    finally:
        monitor.close()


def _compute_cursor_state(
    monitor: CursorMeMonitor,
    cursor_enabled: bool,
    heal_flash_until: float,
    danger_flash_until: float,
    scan_flash_until: float = 0.0,
    cursor_mode: str = "events",
    whisper_flash_until: float = 0.0,
    whisper_flash_state: str = CURSOR_GOOD,
    fg_info: tuple[int, str, str] | None = None,
) -> tuple[str, str]:
    """Keep user's default system cursor untouched unless active mode/event demands 04 comet."""
    if not cursor_enabled:
        return CURSOR_OFFLINE, "Normal (Off)"

    snap = monitor.get_snapshot()
    now = time.time()
    if now < danger_flash_until:
        return CURSOR_DANGER, "Alert pulse"
    if now < heal_flash_until:
        return CURSOR_HEALING, "Shield cleared"
    if snap.crawling or now < scan_flash_until:
        return CURSOR_SCANNING, "Scanning"

    pid, proc_name, title = fg_info if fg_info is not None else _get_foreground_pid_and_proc()
    sig = classify_window_title(title, proc_name)
    if sig and sig.kind in ("tor", "bad_site"):
        return CURSOR_DANGER, f"Alert · {sig.label}"

    if snap.lockdown_active:
        return CURSOR_LOCKDOWN, "Lockdown"

    # Brief fluid comet bloom whenever a cursor whisper is actively responding beside the tip
    if now < whisper_flash_until:
        return whisper_flash_state, "Active"

    mode = (cursor_mode or "events").strip().lower()
    if mode == "browsers":
        if is_browser_foreground_app(proc_name, window_title=title):
            app_label = friendly_app_name(proc_name)
            if sig and sig.kind == "mood":
                return CURSOR_GOOD, app_label
            return CURSOR_IDLE_NET, app_label
    elif mode == "always":
        if is_network_foreground_app(proc_name, pid=pid, external_pids=snap.external_pids):
            app_label = friendly_app_name(proc_name)
            if sig and sig.kind == "mood":
                return CURSOR_GOOD, app_label
            return CURSOR_IDLE_NET, app_label

    offline_label = friendly_app_name(proc_name) if proc_name else "Desktop"
    return CURSOR_OFFLINE, f"Normal · {offline_label}"


def run_interactive(
    use_cmd: bool = False,
    use_tk_ui: bool = False,
    start_in_tray: bool = False,
    no_tray: bool = False,
    demo: bool = False,
    crawl_on_start: bool = False,
    lockdown_on_start: bool = False,
    auto_reload: bool = True,
    instance_lock: SingleInstanceLock | None = None,
) -> int:
    ensure_runtime_dirs()
    if use_cmd:
        set_console_title(f"{APP_NAME} — Network Guardian")

    start_code_sig = compute_code_signature()
    reload_state = {"requested": False, "args": []}
    stop_event = threading.Event()
    tray_ref: list[CursorMeTray] = []
    studio_url_ref = {"url": ""}
    studio_proc_ref = {"proc": None}
    native_win_ref: list[NativeWebViewWindow] = []
    heal_flash = {"until": 0.0}
    danger_flash = {"until": 0.0}
    scan_flash = {"until": 0.0}
    whisper_flash = {"until": 0.0, "state": CURSOR_GOOD}
    sim_loop = {"enabled": False, "next_at": 0.0}

    def _pulse_cursor_for_whisper(glyph: str, duration_s: float = 3.2) -> None:
        now_t = time.time()
        hold = max(1.4, min(4.8, float(duration_s)))
        if glyph in (GLYPH_WARN, GLYPH_TOR, GLYPH_ROUTER):
            danger_flash["until"] = max(danger_flash["until"], now_t + hold)
        elif glyph == GLYPH_SCAN:
            scan_flash["until"] = max(scan_flash["until"], now_t + min(2.6, hold))
        else:
            whisper_flash["state"] = CURSOR_GOOD
            whisper_flash["until"] = max(whisper_flash["until"], now_t + hold)
    powers_cache: dict = {
        "ts": 0.0,
        "iface": "",
        "hosts_ads": False,
        "hosts_adult": False,
        "context_menu": False,
    }
    gui_ref: list[CursorMeDesktopApp] = []

    def _refresh_powers_cache(force: bool = False) -> dict:
        now = time.time()
        if not force and (now - powers_cache["ts"]) < 6.0:
            return powers_cache
        ads_on, adult_on = read_hosts_status()
        powers_cache["ts"] = now
        powers_cache["iface"] = get_active_interface_name() or powers_cache["iface"]
        powers_cache["hosts_ads"] = ads_on
        powers_cache["hosts_adult"] = adult_on
        powers_cache["autoblocked"] = read_autoblocked_domains()
        powers_cache["fw_rules"] = list_all_rules()
        powers_cache["context_menu"] = is_context_menu_installed()
        return powers_cache

    def _get_powers() -> dict:
        c = _refresh_powers_cache(force=False)
        snap = monitor.get_snapshot()
        preset_key = get_current_dns_preset(snap.net_context.dns_servers)
        return {
            "dns_preset": preset_key,
            "dns_servers": snap.net_context.dns_servers,
            "dns_presets": [
                {"key": k, "label": lbl, "desc": desc}
                for k, (lbl, desc, _) in DNS_PRESETS.items()
            ],
            "iface": c["iface"],
            "hosts_ads": c["hosts_ads"],
            "hosts_adult": c["hosts_adult"],
            "adult_ban_active": preset_key in ("cloudflare_family", "adguard_family") or c["hosts_adult"],
            "adblock_active": preset_key in ("adguard_ads", "adguard_family") or c["hosts_ads"],
            "autoblocked_domains": c.get("autoblocked", []),
            "fw_rules": c.get("fw_rules", []),
            "context_menu": c["context_menu"],
        }

    whisper = CursorWhisper(
        is_enabled=lambda: monitor.state.whisper_enabled,
        get_style=lambda: monitor.state.whisper_style,
    )
    uia_reader = WarmUiaReader()
    downloads_sentinel = DownloadsSentinel()
    downloads_sentinel.prime()
    clip_vault = ClipboardVault(max_items=40)
    clip_skip = {"until": 0.0}
    wheel_release_skip = {"until": 0.0}
    try:
        init_clip = get_clipboard_text()
        if init_clip:
            clip_vault.record(init_clip)
    except Exception:
        pass

    def _run_link_xray_async(text: str) -> None:
        if not monitor.state.link_xray:
            return
        url = extract_first_url(text)
        if not url or not is_shortener_url(url):
            return
        scan_flash["until"] = max(scan_flash["until"], time.time() + 1.4)

        def _worker() -> None:
            res = unmask_short_url(url)
            if res is None:
                return
            _, msg_txt, glyph = res
            if glyph in (GLYPH_WARN, GLYPH_TOR):
                danger_flash["until"] = time.time() + 5.0
            whisper.show(msg_txt, glyph=glyph, duration_s=4.2)
            monitor.push_overlay_note("XRAY", msg_txt, mood="creepy" if glyph in (GLYPH_WARN, GLYPH_TOR) else "good")

        threading.Thread(target=_worker, daemon=True, name="cursor-me-xray").start()

    auto_solver = AutoSolver()
    last_alert_ctx: dict = {
        "severity": "OK",
        "title": "all quiet — no recent alerts",
        "details": "your network and downloads look clean right now.",
        "auto_note": "auto-solve armed & watching",
        "ts": 0.0,
    }

    def _apply_auto_solve_async(alert) -> None:
        def _job() -> None:
            outcome = auto_solver.handle_alert(
                kind=alert.kind,
                severity_name=alert.severity.value,
                title=alert.title,
                details=alert.details,
                simulated=bool(alert.simulated),
                enabled=monitor.state.auto_solve_enabled,
            )
            last_alert_ctx["auto_note"] = outcome.summary or last_alert_ctx["auto_note"]
            if outcome.kind == "lockdown" and outcome.acted:
                monitor.set_lockdown_active(True)
                heal_flash["until"] = time.time() + 1.4
            elif outcome.kind == "domain_block" and outcome.acted:
                _refresh_powers_cache(force=True)
            if outcome.summary:
                monitor.push_overlay_note("AUTO", outcome.summary, mood="good" if outcome.acted else "mood")
            if outcome.whisper:
                whisper.show(outcome.whisper, glyph=GLYPH_OK if outcome.acted else GLYPH_WARN, duration_s=3.8, force=True)

        threading.Thread(target=_job, daemon=True, name="cursor-me-autosolve").start()

    def _on_alert(alert) -> None:
        last_alert_ctx["severity"] = alert.severity.value
        last_alert_ctx["title"] = alert.title
        last_alert_ctx["details"] = alert.details
        last_alert_ctx["ts"] = alert.timestamp
        last_alert_ctx["auto_note"] = "evaluating..."
        if alert.severity.rank >= 2:
            danger_flash["until"] = time.time() + 7.5
        if tray_ref:
            tray_ref[0].notify_alert(alert)
        _apply_auto_solve_async(alert)

    def _on_whisper(text: str, glyph: str) -> None:
        _pulse_cursor_for_whisper(glyph, 4.0)
        whisper.show(text, glyph=glyph, duration_s=4.2)

    def _on_pulse(kind: str, duration_s: float = 1.8) -> None:
        hold = max(0.8, min(2.5, float(duration_s)))
        if kind == "scan":
            scan_flash["until"] = max(scan_flash["until"], time.time() + hold)
        else:
            whisper_flash["state"] = CURSOR_GOOD
            whisper_flash["until"] = max(whisper_flash["until"], time.time() + hold)

    monitor = CursorMeMonitor(on_alert=_on_alert, on_whisper=_on_whisper, on_pulse=_on_pulse)
    whisper.start()

    cursor = CursorController(
        is_enabled=lambda: monitor.state.cursor_glow_enabled,
        get_style=lambda: monitor.state.cursor_style,
        get_fps=lambda: monitor.state.cursor_fps,
        get_idle_s=get_idle_seconds,
        get_all_types=lambda: monitor.state.cursor_all_types,
    )
    cursor_started = cursor.start()

    def _request_quit() -> None:
        stop_event.set()
        if native_win_ref:
            native_win_ref[0].quit()
        if gui_ref:
            gui_ref[0].quit()

    def _toggle_lockdown() -> tuple[bool, str]:
        if get_lockdown_status():
            res = disable_lockdown()
            monitor.set_lockdown_active(res.active)
            if res.ok:
                heal_flash["until"] = time.time() + 2.2
                whisper.show("lockdown lifted", GLYPH_OK, duration_s=3.4, force=True)
                monitor.push_overlay_note("LOCKDOWN OFF", monitor.quips.get("lockdown_off"), mood="heal")
            else:
                whisper.show("need admin perms", GLYPH_WARN, duration_s=3.8, force=True)
            return res.ok, res.message
        res = enable_lockdown()
        monitor.set_lockdown_active(res.active)
        if res.ok:
            whisper.show("lockdown sealed", GLYPH_OK, duration_s=3.6, force=True)
            monitor.push_overlay_note("LOCKDOWN ON", monitor.quips.get("lockdown_on"), mood="creepy")
        else:
            whisper.show("need admin perms", GLYPH_WARN, duration_s=3.8, force=True)
        return res.ok, res.message

    def _toggle_animate() -> bool:
        nv = not monitor.state.animate_tray
        monitor.state.set_animate_tray(nv)
        return nv

    def _toggle_whisper() -> bool:
        nv = not monitor.state.whisper_enabled
        monitor.state.set_whisper_enabled(nv)
        return nv

    def _toggle_selection_whisper() -> bool:
        nv = not monitor.state.selection_whisper_enabled
        monitor.state.set_selection_whisper_enabled(nv)
        return nv

    def _toggle_cursor_glow() -> bool:
        nv = not monitor.state.cursor_glow_enabled
        monitor.state.set_cursor_glow_enabled(nv)
        if not nv:
            cursor.restore()
            monitor.set_cursor_status(CURSOR_OFFLINE, "Normal (Off)")
        return nv

    def _set_cursor_style(style: str) -> str:
        monitor.state.set_cursor_style(style)
        return monitor.state.cursor_style

    def _heal_with_flash() -> int:
        cleared = monitor.heal_all_alerts()
        heal_flash["until"] = time.time() + 2.4
        danger_flash["until"] = 0.0
        if tray_ref:
            tray_ref[0].trigger_heal_flash()
        whisper.show(f"cleared · {cleared} alert(s)", GLYPH_OK, duration_s=2.8)
        return cleared

    def _trust_with_flash() -> str:
        msg = monitor.trust_latest_new_device()
        if msg:
            heal_flash["until"] = time.time() + 1.8
            if tray_ref:
                tray_ref[0].trigger_heal_flash(duration_s=1.8)
            whisper.show("device approved", GLYPH_OK, duration_s=2.8)
        return msg

    def _show_test_whisper(kind: str = "fake") -> str:
        if kind == "restore":
            danger_flash["until"] = 0.0
            scan_flash["until"] = 0.0
            heal_flash["until"] = 0.0
            whisper_flash["until"] = 0.0
            cursor.restore()
            monitor.set_cursor_status(CURSOR_OFFLINE, "Normal (Reset)")
            whisper.show("cursor restored", GLYPH_OK, duration_s=2.4, force=True)
            return "Restored default system cursor."
        samples = {
            "fake": ("link might be fake", GLYPH_WARN),
            "tor": ("tor blocked · 9050", GLYPH_TOR),
            "scan": ("port scan · 198.51.x", GLYPH_SCAN),
            "router": ("router id changed", GLYPH_ROUTER),
        }
        txt, glyph = samples.get(kind, samples["fake"])
        _pulse_cursor_for_whisper(glyph, 4.0)
        whisper.show(txt, glyph, duration_s=4.2, force=True)
        return f"Previewed: {txt}"

    def _get_prefs() -> dict:
        return {
            "cursor_glow": monitor.state.cursor_glow_enabled,
            "cursor_mode": monitor.state.cursor_mode,
            "cursor_all_types": monitor.state.cursor_all_types,
            "cursor_style": monitor.state.cursor_style,
            "cursor_fps": monitor.state.cursor_fps,
            "whisper": monitor.state.whisper_enabled,
            "whisper_style": monitor.state.whisper_style,
            "selection_whisper": monitor.state.selection_whisper_enabled,
            "auto_clean_links": monitor.state.auto_clean_links,
            "link_xray": monitor.state.link_xray,
            "downloads_sentinel": monitor.state.downloads_sentinel,
            "auto_solve": monitor.state.auto_solve_enabled,
            "paste_intent": monitor.state.paste_intent_enabled,
            "wheel_clip": monitor.state.wheel_clip_enabled,
            "wheel_trigger": monitor.state.wheel_clip_trigger,
            "wheel_autopaste": monitor.state.wheel_clip_autopaste,
            "clip_count": clip_vault.count,
            "power_mode": get_power_mode(),
            "uia_warm": uia_reader.is_warm,
            "sim_loop": bool(sim_loop["enabled"]),
            "sim_next_s": max(0, int(round(sim_loop["next_at"] - time.time()))) if (sim_loop["enabled"] and sim_loop["next_at"] > 0) else 0,
            "overlay": monitor.state.whisper_enabled,
            "animate_tray": monitor.state.animate_tray,
            "mute": monitor.state.muted,
        }

    def _dispatch_action(action: str, body: dict) -> dict:
        if action == "crawl":
            monitor.trigger_lan_crawl()
            whisper.show("scanning wi-fi...", GLYPH_SCAN, duration_s=2.5)
            return {"ok": True, "message": "Scanning your Wi-Fi silently..."}
        if action == "heal":
            n = _heal_with_flash()
            return {"ok": True, "message": f"Cleared {n} alert(s)."}
        if action == "trust":
            msg = _trust_with_flash()
            return {"ok": bool(msg), "message": msg or "No new Wi-Fi devices waiting."}
        if action == "joke":
            joke = monitor.drop_joke()
            return {"ok": True, "message": joke}
        if action == "toggle_lockdown":
            ok, msg = _toggle_lockdown()
            return {"ok": ok, "message": msg}
        if action == "toggle_cursor_glow":
            on = _toggle_cursor_glow()
            return {"ok": True, "message": f"Cursor sheen {'ON' if on else 'OFF (stock arrow)'}."}
        if action == "toggle_whisper":
            on = _toggle_whisper()
            return {"ok": True, "message": f"Mono cursor whisper {'ON' if on else 'OFF'}."}
        if action == "toggle_selection_whisper":
            on = _toggle_selection_whisper()
            return {"ok": True, "message": f"selection whisper {'ON' if on else 'OFF'}."}
        if action == "toggle_auto_clean":
            nv = not monitor.state.auto_clean_links
            monitor.state.set_auto_clean_links(nv)
            return {"ok": True, "message": f"auto-clean trackers {'ON' if nv else 'OFF'}."}
        if action == "toggle_link_xray":
            nv = not monitor.state.link_xray
            monitor.state.set_link_xray(nv)
            return {"ok": True, "message": f"link x-ray {'ON' if nv else 'OFF'}."}
        if action == "toggle_downloads_sentinel":
            nv = not monitor.state.downloads_sentinel
            monitor.state.set_downloads_sentinel(nv)
            if nv:
                downloads_sentinel.prime()
            return {"ok": True, "message": f"downloads sentinel {'ON' if nv else 'OFF'}."}
        if action == "toggle_auto_solve":
            nv = not monitor.state.auto_solve_enabled
            monitor.state.set_auto_solve_enabled(nv)
            whisper.show(f"auto-solve {'on' if nv else 'off'}", GLYPH_OK if nv else GLYPH_WARN, duration_s=2.4, force=True)
            return {"ok": True, "message": f"auto-solve defense {'ON' if nv else 'OFF'}."}
        if action == "toggle_paste_intent":
            nv = not monitor.state.paste_intent_enabled
            monitor.state.set_paste_intent_enabled(nv)
            return {"ok": True, "message": f"paste-intent clipboard popup {'ON' if nv else 'OFF (ctrl+alt+v only)'}."}
        if action == "toggle_wheel_clip":
            nv = not monitor.state.wheel_clip_enabled
            monitor.state.set_wheel_clip_enabled(nv)
            lbl = WHEEL_TRIGGER_LABELS.get(monitor.state.wheel_clip_trigger, "alt + scroll")
            return {"ok": True, "message": f"{lbl} clipboard {'ON' if nv else 'OFF'}."}
        if action == "set_wheel_trigger":
            tr = str(body.get("trigger", "alt") or "alt").strip().lower()
            monitor.state.set_wheel_clip_trigger(tr)
            lbl = WHEEL_TRIGGER_LABELS.get(monitor.state.wheel_clip_trigger, "alt + scroll")
            whisper.show(lbl, GLYPH_OK, duration_s=2.2, force=True, instant=True)
            return {"ok": True, "message": f"wheel shortcut: {lbl}"}
        if action == "toggle_wheel_autopaste":
            nv = not monitor.state.wheel_clip_autopaste
            monitor.state.set_wheel_clip_autopaste(nv)
            return {"ok": True, "message": f"wheel auto-paste {'ON' if nv else 'OFF (copy only)'}."}
        if action == "open_clipboard":
            clip_dialog.toggle()
            return {"ok": True, "message": f"clipboard vault ({clip_vault.count} ram-only)"}
        if action == "clear_autoblocks":
            ok, msg = clear_autoblocked_domains()
            _refresh_powers_cache(force=True)
            whisper.show("auto-blocks cleared" if ok else "need admin perms", GLYPH_OK if ok else GLYPH_WARN, duration_s=2.8, force=True)
            return {"ok": ok, "message": msg}
        if action == "fw_add":
            kind = str(body.get("kind", "ip"))
            target = str(body.get("target", ""))
            direction = str(body.get("direction", "both"))
            proto = str(body.get("proto", "TCP"))
            sink_ip = str(body.get("sink_ip", "0.0.0.0"))
            label = str(body.get("label", ""))
            ok, msg = add_firewall_rule(kind, target, direction=direction, proto=proto, sink_ip=sink_ip, label=label)
            _refresh_powers_cache(force=True)
            if ok:
                monitor.push_overlay_note("FW", msg, mood="good")
                whisper.show(msg[:30], GLYPH_OK, duration_s=3.2, force=True)
            else:
                whisper.show(msg[:28], GLYPH_WARN, duration_s=3.2, force=True)
            return {"ok": ok, "message": msg}
        if action == "fw_remove":
            rid = str(body.get("id", ""))
            kind = str(body.get("kind", ""))
            target = str(body.get("target", ""))
            ok, msg = remove_rule(rid, kind=kind, target=target)
            _refresh_powers_cache(force=True)
            whisper.show("rule removed" if ok else msg[:28], GLYPH_OK if ok else GLYPH_WARN, duration_s=2.6, force=True)
            return {"ok": ok, "message": msg}
        if action == "fw_clear_all":
            ok, msg = clear_all_custom_rules()
            _refresh_powers_cache(force=True)
            whisper.show("rules cleared" if ok else msg[:28], GLYPH_OK if ok else GLYPH_WARN, duration_s=2.8, force=True)
            return {"ok": ok, "message": msg}
        if action == "relaunch_app":
            import subprocess
            exe = str(body.get("exe_path", "")).strip()
            p = Path(exe)
            if not exe or not p.is_file() or p.suffix.lower() != ".exe":
                return {"ok": False, "message": "cannot relaunch (executable not found)"}
            try:
                subprocess.Popen([str(p)], cwd=str(p.parent), close_fds=True)
                whisper.show(f"relaunched {p.stem[:18]}", GLYPH_OK, duration_s=2.8, force=True)
                return {"ok": True, "message": f"relaunched {p.name}"}
            except OSError as exc:
                return {"ok": False, "message": f"relaunch failed: {exc}"}
        if action == "inspect_last_alert":
            inspector.toggle()
            return {"ok": True, "message": "alert inspector opened"}
        if action == "clean_clipboard":
            raw = get_clipboard_text()
            cleaned, removed = clean_tracking_url(raw)
            if removed > 0 and set_clipboard_text(cleaned):
                whisper.show(f"cleaned · {removed} tracker(s)", GLYPH_OK, duration_s=3.4, force=True)
                return {"ok": True, "message": f"stripped {removed} tracker param(s)"}
            lvl, verdict = scan_text_safety(raw)
            whisper.show(verdict[:32], GLYPH_WARN if lvl == "warn" else GLYPH_OK, duration_s=3.4, force=True)
            _run_link_xray_async(raw)
            return {"ok": True, "message": f"clipboard: {verdict}"}
        if action == "open_palette":
            spotlight.toggle()
            return {"ok": True, "message": "command palette opened"}
        if action == "peek_selection":
            txt = uia_reader.read() or read_uia_selection() or get_clipboard_text()
            info = classify_auto_selection(txt, source="manual")
            if info:
                if info.urgent:
                    _pulse_cursor_for_whisper(info.glyph, 3.6)
                whisper.show(info.message, info.glyph, duration_s=3.4, force=True)
                return {"ok": True, "message": f"selection ({info.kind}): {info.message}"}
            return {"ok": False, "message": "no text or link selected"}
        if action == "toggle_animate":
            on = _toggle_animate()
            return {"ok": True, "message": f"Tray animation {'ON' if on else 'OFF'}."}
        if action == "toggle_mute":
            on = monitor.toggle_mute()
            return {"ok": True, "message": f"Pop-ups {'muted' if on else 'active'}."}
        if action == "set_cursor_style":
            st = _set_cursor_style(str(body.get("style", "comet")))
            return {"ok": True, "message": f"Cursor finish: {st}"}
        if action == "set_cursor_mode":
            mode = str(body.get("mode", "events") or "events").strip().lower()
            monitor.state.set_cursor_mode(mode)
            return {"ok": True, "message": f"cursor mode: {monitor.state.cursor_mode}"}
        if action == "toggle_cursor_all_types":
            nv = not monitor.state.cursor_all_types
            monitor.state.set_cursor_all_types(nv)
            return {"ok": True, "message": f"all cursor types (hand/ibeam/resize/wait): {'ON' if nv else 'OFF (arrow only)'}"}
        if action == "set_cursor_fps":
            fps = int(body.get("fps", 30) or 30)
            monitor.state.set_cursor_fps(fps)
            return {"ok": True, "message": f"cursor fps set to {monitor.state.cursor_fps}"}
        if action == "set_whisper_style":
            ws = str(body.get("style", "chip") or "chip").strip().lower()
            monitor.state.set_whisper_style(ws)
            _pulse_cursor_for_whisper(GLYPH_OK, 3.0)
            whisper.show(f"style · {monitor.state.whisper_style}", GLYPH_OK, duration_s=3.4, force=True)
            return {"ok": True, "message": f"popup design: {monitor.state.whisper_style}"}
        if action == "test_whisper":
            msg = _show_test_whisper(str(body.get("kind", "fake")))
            return {"ok": True, "message": msg}
        if action == "sim_attack_link":
            # Harmless local drill: SCAN (0.65s) -> DANGER cursor pulse (7.5s) + popup + [SIM] alert
            scan_flash["until"] = time.time() + 0.70
            whisper.show("scanning link...", GLYPH_SCAN, duration_s=0.9, force=True)

            def _trigger_hit() -> None:
                danger_flash["until"] = time.time() + 7.5
                monitor.inject_simulated_attack_link()
                whisper.show("paypa1.example · fake!", GLYPH_WARN, duration_s=4.5, force=True)

            threading.Timer(0.65, _trigger_hit).start()
            return {"ok": True, "message": "[sim] scanning -> fake attack link triggered (click clear alerts to heal)"}
        if action == "toggle_sim_loop":
            nv = not sim_loop["enabled"]
            sim_loop["enabled"] = nv
            if nv:
                sim_loop["next_at"] = time.time() + 1.2
                whisper.show("sim loop armed · 5-15s", GLYPH_SCAN, duration_s=2.6, force=True)
                return {"ok": True, "message": "sim loop ON (random attacks every 5-15s, click again to stop)"}
            sim_loop["next_at"] = 0.0
            whisper.show("sim loop stopped", GLYPH_OK, duration_s=2.4, force=True)
            return {"ok": True, "message": "sim loop OFF"}
        if action == "set_dns":
            preset = str(body.get("preset", "dhcp"))
            res = apply_dns_preset(preset)
            if res.ok:
                ips = DNS_PRESETS.get(preset, ("", "", []))[2]
                monitor.sync_dns_baseline(ips if ips else None)
                danger_flash["until"] = 0.0
                heal_flash["until"] = time.time() + 1.8
                whisper.show(res.message[:32], GLYPH_OK, duration_s=3.0)
            else:
                whisper.show("need admin perms" if res.needs_admin else res.message[:28], GLYPH_WARN, duration_s=3.4)
            _refresh_powers_cache(force=True)
            return {"ok": res.ok, "message": res.message}
        if action == "toggle_hosts_ads":
            ads_on, _ = read_hosts_status()
            res = set_hosts_block("ADS", AD_BLOCK_DOMAINS, not ads_on)
            _refresh_powers_cache(force=True)
            whisper.show(res.message[:30], GLYPH_OK if res.ok else GLYPH_WARN, duration_s=3.0)
            return {"ok": res.ok, "message": res.message}
        if action == "toggle_adult_ban":
            _, adult_on = read_hosts_status()
            snap_now = monitor.get_snapshot()
            cur_dns = get_current_dns_preset(snap_now.net_context.dns_servers)
            want_on = not (adult_on or cur_dns in ("cloudflare_family", "adguard_family"))
            dns_target = "adguard_family" if want_on else "cloudflare"
            r1 = apply_dns_preset(dns_target)
            r2 = set_hosts_block("ADULT", ADULT_BLOCK_DOMAINS, want_on)
            if r1.ok:
                monitor.sync_dns_baseline(DNS_PRESETS[dns_target][2])
                danger_flash["until"] = 0.0
                heal_flash["until"] = time.time() + 1.8
            _refresh_powers_cache(force=True)
            ok = r1.ok or r2.ok
            msg = "adult/porn ban enabled (dns + hosts)" if (ok and want_on) else "adult/porn ban removed" if ok else r1.message
            whisper.show("adult ban on" if (ok and want_on) else "adult ban off" if ok else "need admin perms", GLYPH_OK if ok else GLYPH_WARN, duration_s=3.2)
            return {"ok": ok, "message": msg}
        if action == "one_click_adblock":
            snap_now = monitor.get_snapshot()
            cur_dns = get_current_dns_preset(snap_now.net_context.dns_servers)
            ads_on, _ = read_hosts_status()
            want_on = not (ads_on and cur_dns in ("adguard_ads", "adguard_family"))
            dns_target = "adguard_ads" if want_on else "dhcp"
            r1 = apply_dns_preset(dns_target)
            r2 = set_hosts_block("ADS", AD_BLOCK_DOMAINS, want_on)
            if r1.ok:
                ips = DNS_PRESETS[dns_target][2]
                monitor.sync_dns_baseline(ips if ips else None)
                danger_flash["until"] = 0.0
                heal_flash["until"] = time.time() + 1.8
            _refresh_powers_cache(force=True)
            ok = r1.ok or r2.ok
            msg = "ad & tracker shield ON (dns + hosts)" if (ok and want_on) else "ad shield OFF" if ok else r1.message
            whisper.show("ad shield on" if (ok and want_on) else "ad shield off" if ok else "need admin perms", GLYPH_OK if ok else GLYPH_WARN, duration_s=3.2)
            return {"ok": ok, "message": msg}
        if action == "flush_dns":
            res = flush_dns_cache()
            whisper.show("dns flushed", GLYPH_OK, duration_s=2.4)
            return {"ok": res.ok, "message": res.message}
        if action == "toggle_context_menu":
            if is_context_menu_installed():
                res = remove_context_menu()
            else:
                res = install_context_menu()
            _refresh_powers_cache(force=True)
            whisper.show(res.message[:30], GLYPH_OK if res.ok else GLYPH_WARN, duration_s=3.0)
            return {"ok": res.ok, "message": res.message}
        if action == "check_clipboard":
            lvl, verdict = scan_text_safety(get_clipboard_text())
            whisper.show(verdict[:32], GLYPH_WARN if lvl == "warn" else GLYPH_OK, duration_s=3.6, force=True)
            return {"ok": True, "message": f"clipboard: {verdict}"}
        if action == "trust_mac":
            mac = str(body.get("mac", "")).strip()
            lbl = str(body.get("label", "Trusted Device")).strip()
            if mac:
                monitor.state.trust_device(mac, lbl)
                monitor._poll_arp(time.time())
                whisper.show("device approved", GLYPH_OK, duration_s=2.5)
                return {"ok": True, "message": f"approved {mac}"}
            return {"ok": False, "message": "missing mac"}
        if action == "open_guide":
            license_store.set_onboarding_completed(False)
            return {"ok": True, "message": "opening quick guide"}
        if action == "install_theme":
            from .theme_installer import install_macos_cursor_theme
            ok, msg = install_macos_cursor_theme()
            whisper.show("macos theme applied" if ok else msg[:28], GLYPH_OK if ok else GLYPH_WARN, duration_s=3.0, force=True)
            return {"ok": ok, "message": msg}
        if action == "restore_theme":
            from .theme_installer import restore_previous_cursor_theme
            ok, msg = restore_previous_cursor_theme()
            whisper.show("previous theme restored" if ok else msg[:28], GLYPH_OK if ok else GLYPH_WARN, duration_s=3.0, force=True)
            return {"ok": ok, "message": msg}
        if action == "quit":
            threading.Timer(0.2, _request_quit).start()
            return {"ok": True, "message": "Closing & restoring stock cursor..."}
        return {"ok": False, "message": f"Unknown action: {action}"}

    # Initial poll
    monitor.set_lockdown_active(get_lockdown_status())
    monitor.poll_once()
    if lockdown_on_start:
        _toggle_lockdown()
    if crawl_on_start:
        monitor.trigger_lan_crawl()

    # Start Studio Glass loopback server (used unless --cmd or --tk)
    studio_server: StudioServer | None = None
    native_win: NativeWebViewWindow | None = None
    open_studio_fn = None
    license_store = LicenseStore()
    if not use_cmd and not use_tk_ui:
        _refresh_powers_cache(force=True)
        studio_server = StudioServer(
            get_snapshot=monitor.get_snapshot,
            get_prefs=_get_prefs,
            dispatch_action=_dispatch_action,
            get_powers=_get_powers,
            license_store=license_store,
        )
        studio_server.start()
        studio_url_ref["url"] = studio_server.url
        write_instance_info(studio_server.url, studio_server.token, start_code_sig)

        if os.name == "nt" and is_native_webview_available():
            native_win = NativeWebViewWindow(
                url=studio_server.url,
                title=APP_NAME,
                start_hidden=start_in_tray,
            )
            native_win_ref.append(native_win)

            def _open_studio_once():
                if native_win_ref:
                    native_win_ref[0].show()
                    return native_win_ref[0]
                existing = studio_proc_ref["proc"]
                if existing is not None and existing.poll() is None:
                    return existing
                proc = launch_studio_window(studio_url_ref["url"])
                studio_proc_ref["proc"] = proc
                return proc
        else:
            def _open_studio_once():
                existing = studio_proc_ref["proc"]
                if existing is not None and existing.poll() is None:
                    return existing
                proc = launch_studio_window(studio_url_ref["url"])
                studio_proc_ref["proc"] = proc
                return proc

        open_studio_fn = _open_studio_once

    def _on_spotlight_cmd(cmd: str) -> None:
        if cmd.startswith("ws:"):
            _dispatch_action("set_whisper_style", {"style": cmd.split(":", 1)[1]})
        elif cmd.startswith("fps:"):
            _dispatch_action("set_cursor_fps", {"fps": int(cmd.split(":", 1)[1])})
        elif cmd == "open_ui":
            if open_studio_fn is not None:
                open_studio_fn()
            elif gui_ref:
                gui_ref[0].toggle_visible()
        else:
            _dispatch_action(cmd, {})

    spotlight = SpotlightLauncher(on_command=_on_spotlight_cmd)
    inspector = AlertInspector(
        get_latest=lambda: dict(last_alert_ctx),
        on_action=_on_spotlight_cmd,
    )
    clip_dialog = ClipboardDialog(
        vault=clip_vault,
        on_feedback=lambda msg, urgent: (
            _pulse_cursor_for_whisper(GLYPH_WARN, 3.0) if urgent else None,
            whisper.show(msg, GLYPH_WARN if urgent else GLYPH_OK, duration_s=2.4, force=True),
        ),
        on_internal_copy=lambda: clip_skip.__setitem__("until", time.monotonic() + 1.0),
        uia_edit_check=uia_reader.check_focus_editable,
    )
    wheel_cycler = WheelClipboardCycler(
        vault=clip_vault,
        is_enabled=lambda: monitor.state.wheel_clip_enabled and monitor.state.whisper_enabled,
        get_trigger=lambda: monitor.state.wheel_clip_trigger,
        get_autopaste=lambda: monitor.state.wheel_clip_autopaste,
        on_preview=lambda msg, glyph, dur: whisper.show(msg, glyph=glyph, duration_s=dur, force=True, instant=True),
        on_internal_copy=lambda: clip_skip.__setitem__("until", time.monotonic() + 1.0),
        on_handled_release=lambda: wheel_release_skip.__setitem__("until", time.monotonic() + 0.6),
        uia_edit_check=uia_reader.check_focus_editable,
    )
    wheel_cycler.start()

    # Fallback Tk GUI if requested or no Chromium browser exists
    gui_app: CursorMeDesktopApp | None = None
    if not use_cmd and use_tk_ui:
        gui_app = CursorMeDesktopApp(
            get_snapshot=monitor.get_snapshot,
            on_crawl=monitor.trigger_lan_crawl,
            on_heal=_heal_with_flash,
            on_trust=_trust_with_flash,
            on_joke=monitor.drop_joke,
            on_toggle_lockdown=_toggle_lockdown,
            on_toggle_cursor_glow=_toggle_cursor_glow,
            on_toggle_overlay=_toggle_whisper,
            on_toggle_animate=_toggle_animate,
            on_toggle_mute=monitor.toggle_mute,
            get_prefs=_get_prefs,
            on_quit=_request_quit,
            start_hidden=start_in_tray,
        )
        gui_ref.append(gui_app)

    tray_started = False
    if not no_tray:
        tray = CursorMeTray(
            get_snapshot=monitor.get_snapshot,
            on_crawl=monitor.trigger_lan_crawl,
            on_heal=_heal_with_flash,
            on_joke=monitor.drop_joke,
            on_toggle_mute=monitor.toggle_mute,
            on_quit=_request_quit,
            has_console=(use_cmd and os.name == "nt"),
            is_animated=lambda: monitor.state.animate_tray,
            on_toggle_animate=_toggle_animate,
            is_overlay_enabled=lambda: monitor.state.whisper_enabled,
            on_toggle_overlay=_toggle_whisper,
            on_show_bubble=lambda: _show_test_whisper("fake"),
            on_toggle_lockdown=_toggle_lockdown,
            is_cursor_glow_enabled=lambda: monitor.state.cursor_glow_enabled,
            on_toggle_cursor_glow=_toggle_cursor_glow,
            on_toggle_ui=(open_studio_fn if open_studio_fn is not None else (gui_app.toggle_visible if gui_app else None)),
        )
        tray_ref.append(tray)
        tray_started = tray.start_background()
        if use_cmd and tray_started and start_in_tray:
            hide_console()

    # Background loops (adaptive active-when-used power throttling!)
    def _monitor_loop() -> None:
        demo_step = 0
        last_demo = time.time()
        while not stop_event.is_set():
            try:
                monitor.poll_once()
                if demo and (time.time() - last_demo) >= 4.0:
                    monitor.inject_demo_event(demo_step)
                    demo_step += 1
                    last_demo = time.time()
            except Exception:
                pass
            mode = get_power_mode()
            wait_s = 8.0 if mode == MODE_SLEEP else 4.0 if mode == MODE_QUIET else POLL_INTERVAL_S
            stop_event.wait(wait_s)

    def _cursor_watch_loop() -> None:
        while not stop_event.is_set():
            try:
                st_key, st_label = _compute_cursor_state(
                    monitor,
                    cursor_enabled=(cursor_started and monitor.state.cursor_glow_enabled),
                    heal_flash_until=heal_flash["until"],
                    danger_flash_until=danger_flash["until"],
                    scan_flash_until=scan_flash["until"],
                    cursor_mode=monitor.state.cursor_mode,
                    whisper_flash_until=whisper_flash["until"],
                    whisper_flash_state=whisper_flash["state"],
                )
                cursor.set_state(st_key)
                monitor.set_cursor_status(st_key, st_label)
            except Exception:
                pass
            mode = get_power_mode()
            wait_s = 2.5 if mode == MODE_SLEEP else 1.0 if mode == MODE_QUIET else 0.25
            stop_event.wait(wait_s)

    # Lightweight selection/clipboard watcher + auto tracking cleaner + short-link X-Ray
    def _selection_watch_loop() -> None:
        last_seq = get_clipboard_seq_num()
        while not stop_event.is_set():
            try:
                seq = get_clipboard_seq_num()
                if seq and seq != last_seq:
                    last_seq = seq
                    clip = get_clipboard_text()
                    cleaned_note = ""
                    removed = 0
                    if monitor.state.auto_clean_links:
                        cleaned, removed = clean_tracking_url(clip)
                        if removed > 0 and set_clipboard_text(cleaned):
                            clip = cleaned
                            last_seq = get_clipboard_seq_num()
                            cleaned_note = f"cleaned · {removed} tracker(s)"
                    # Record every non-secret copy inside the RAM-only Clipboard Vault!
                    if time.monotonic() >= clip_skip["until"] and clip:
                        clip_vault.record(clip, cleaned_count=removed)
                    if time.monotonic() < clip_skip["until"]:
                        continue
                    if monitor.state.selection_whisper_enabled and monitor.state.whisper_enabled:
                        if cleaned_note:
                            _pulse_cursor_for_whisper(GLYPH_OK, 3.0)
                            whisper.show(cleaned_note, glyph=GLYPH_OK, duration_s=3.4)
                            monitor.push_overlay_note("CLEAN", cleaned_note, mood="good")
                        else:
                            info = classify_auto_selection(clip, source="copy")
                            if info is not None:
                                if info.urgent:
                                    _pulse_cursor_for_whisper(info.glyph, 3.8)
                                whisper.show(info.message, glyph=info.glyph, duration_s=3.6 if info.urgent else 2.8)
                                monitor.push_overlay_note("CLIP", info.message, mood="creepy" if info.urgent else "good")
                                if info.kind == "threat" and "fake" in info.message and monitor.state.auto_solve_enabled:
                                    def _blk_clip(raw_txt=clip) -> None:
                                        out = auto_solver.handle_bad_link_text(raw_txt, True)
                                        if out.acted:
                                            _refresh_powers_cache(force=True)
                                            monitor.push_overlay_note("AUTO", out.summary, mood="good")
                                            whisper.show(out.whisper, GLYPH_OK, duration_s=3.6, force=True)
                                    threading.Thread(target=_blk_clip, daemon=True).start()
                        _run_link_xray_async(clip)
            except Exception:
                pass
            mode = get_power_mode()
            stop_event.wait(3.0 if mode == MODE_SLEEP else 1.5 if mode == MODE_QUIET else 0.6)

    # Quiet Downloads Folder Sentinel (only flags newly dropped files)
    def _downloads_watch_loop() -> None:
        while not stop_event.is_set():
            try:
                if monitor.state.downloads_sentinel:
                    for finding in downloads_sentinel.poll():
                        scan_flash["until"] = max(scan_flash["until"], time.time() + 1.6)
                        if finding.severity == "danger":
                            danger_flash["until"] = time.time() + 6.5
                        elif finding.severity == "warn":
                            danger_flash["until"] = time.time() + 3.5
                        whisper.show(finding.whisper, glyph=finding.glyph, duration_s=4.5)
                        monitor.push_overlay_note("DOWNLOAD", finding.detail, mood="creepy" if finding.severity == "danger" else "good")
            except Exception:
                pass
            mode = get_power_mode()
            stop_event.wait(20.0 if mode == MODE_SLEEP else 10.0 if mode == MODE_QUIET else 4.0)

    # Lazy demand-driven drag-select scanner (0MB PowerShell when unused! Auto-unloads after 45s idle!)
    def _drag_select_watch_loop() -> None:
        if os.name != "nt":
            return
        import math

        u = ctypes.windll.user32
        u.GetAsyncKeyState.argtypes = [ctypes.c_int]
        u.GetAsyncKeyState.restype = ctypes.c_short

        class _PT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        def _pos() -> tuple[int, int]:
            pt = _PT()
            if u.GetCursorPos(ctypes.byref(pt)):
                return int(pt.x), int(pt.y)
            return 0, 0

        was_down = False
        down_xy = (0, 0)
        last_click_ts = 0.0
        last_click_xy = (0, 0)
        last_sel_txt = ""
        last_sel_ts = 0.0
        last_quiet_popup_ts = 0.0

        while not stop_event.is_set():
            try:
                # Automatically release ~94MB PowerShell UIA worker after 45s unused!
                uia_reader.maybe_unload_idle()
                mode = get_power_mode()
                if mode == MODE_SLEEP:
                    was_down = False
                    stop_event.wait(1.0)
                    continue
                enabled = monitor.state.selection_whisper_enabled and monitor.state.whisper_enabled
                is_down = bool(u.GetAsyncKeyState(0x01) & 0x8000)
                if is_down and not was_down:
                    down_xy = _pos()
                elif was_down and not is_down:
                    up_xy = _pos()
                    now_m = time.monotonic()
                    drag_dist = math.hypot(up_xy[0] - down_xy[0], up_xy[1] - down_xy[1])
                    is_dbl = (now_m - last_click_ts) <= 0.48 and math.hypot(up_xy[0] - last_click_xy[0], up_xy[1] - last_click_xy[1]) <= 10.0
                    last_click_ts = now_m
                    last_click_xy = up_xy
                    if enabled and (drag_dist >= 10.0 or is_dbl) and time.monotonic() >= wheel_release_skip["until"]:
                        # Brief settle so browsers/editors finalize the highlight range
                        stop_event.wait(0.065)
                        if stop_event.is_set():
                            return
                        txt = uia_reader.read(up_xy[0], up_xy[1])
                        if not txt:
                            last_sel_txt = ""
                        else:
                            info = classify_auto_selection(txt, source="drag")
                            if info is not None:
                                now_sel = time.monotonic()
                                is_dup = (txt == last_sel_txt and (now_sel - last_sel_ts) < 15.0)
                                is_cooled = info.urgent or (now_sel - last_quiet_popup_ts) >= 3.0
                                if not is_dup and is_cooled:
                                    last_sel_txt = txt
                                    last_sel_ts = now_sel
                                    if not info.urgent:
                                        last_quiet_popup_ts = now_sel
                                    # Only morph the cursor automatically on urgent threats/secrets/http warnings!
                                    if info.urgent:
                                        _pulse_cursor_for_whisper(info.glyph, 3.8)
                                    whisper.show(info.message, glyph=info.glyph, duration_s=3.8 if info.urgent else 2.5)
                                    monitor.push_overlay_note("SELECT", info.message, mood="creepy" if info.urgent else "good")
                                    if info.kind == "threat" and "fake" in info.message and monitor.state.auto_solve_enabled:
                                        def _blk_sel(raw_txt=txt) -> None:
                                            out = auto_solver.handle_bad_link_text(raw_txt, True)
                                            if out.acted:
                                                _refresh_powers_cache(force=True)
                                                monitor.push_overlay_note("AUTO", out.summary, mood="good")
                                                whisper.show(out.whisper, GLYPH_OK, duration_s=3.6, force=True)
                                        threading.Thread(target=_blk_sel, daemon=True).start()
                                    if info.is_link:
                                        _run_link_xray_async(txt)
                was_down = is_down
                stop_event.wait(0.25 if mode == MODE_QUIET else 0.06)
            except Exception:
                stop_event.wait(0.25)

    # Passive non-blocking Ctrl+V paste-intent watcher:
    # - Empty clipboard + saved items -> opens Clipboard Vault immediately
    # - Double Ctrl+V within 0.55s -> opens Clipboard Vault as paste chooser
    # - Ctrl+V on a risky/fake/http link -> brief warning suggestion (ctrl+alt+v to review)
    def _paste_intent_watch_loop() -> None:
        if os.name != "nt":
            return
        u = ctypes.windll.user32
        u.GetAsyncKeyState.argtypes = [ctypes.c_int]
        u.GetAsyncKeyState.restype = ctypes.c_short
        VK_CONTROL, VK_MENU, VK_SHIFT, VK_V = 0x11, 0x12, 0x10, 0x56
        was_v = False
        last_v_ts = 0.0
        last_warn_ts = 0.0
        while not stop_event.is_set():
            try:
                mode = get_power_mode()
                if mode == MODE_SLEEP or not monitor.state.paste_intent_enabled:
                    was_v = False
                    stop_event.wait(0.8)
                    continue
                ctrl_dn = bool(u.GetAsyncKeyState(VK_CONTROL) & 0x8000)
                alt_dn = bool(u.GetAsyncKeyState(VK_MENU) & 0x8000)
                shift_dn = bool(u.GetAsyncKeyState(VK_SHIFT) & 0x8000)
                v_dn = bool(u.GetAsyncKeyState(VK_V) & 0x8000)
                if ctrl_dn and not alt_dn and not shift_dn and v_dn and not was_v:
                    now_m = time.monotonic()
                    is_dbl = (now_m - last_v_ts) <= 0.55
                    last_v_ts = now_m
                    if not clip_dialog.is_open:
                        cur_clip = get_clipboard_text()
                        if (not cur_clip.strip() and clip_vault.count > 0) or (is_dbl and clip_vault.count > 0):
                            clip_dialog.open()
                        elif cur_clip.strip() and (now_m - last_warn_ts) >= 4.0:
                            info = classify_auto_selection(cur_clip, source="copy")
                            if info is not None and info.urgent:
                                last_warn_ts = now_m
                                _pulse_cursor_for_whisper(info.glyph, 3.2)
                                whisper.show(f"{info.message[:19]} · alt+v", info.glyph, duration_s=3.4, force=True)
                was_v = v_dn
                stop_event.wait(0.12 if mode == MODE_QUIET else 0.06)
            except Exception:
                stop_event.wait(0.25)

    # Global hotkeys: Ctrl+Alt+D (read selection), Ctrl+Alt+Space (Spotlight), Alt+I (inspect), Ctrl+Alt+V (clipboard vault)
    def _hotkey_loop() -> None:
        if os.name != "nt":
            return
        u = ctypes.windll.user32
        MOD_ALT, MOD_CONTROL, MOD_NOREPEAT = 0x0001, 0x0002, 0x4000
        VK_D, VK_SPACE, VK_I, VK_V = 0x44, 0x20, 0x49, 0x56
        HOTKEY_SEL, HOTKEY_PAL, HOTKEY_INS, HOTKEY_CLIP = 0x4456, 0x4457, 0x4458, 0x4459
        reg_sel = bool(u.RegisterHotKey(None, HOTKEY_SEL, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_D))
        reg_pal = bool(u.RegisterHotKey(None, HOTKEY_PAL, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_SPACE))
        reg_ins = bool(u.RegisterHotKey(None, HOTKEY_INS, MOD_ALT | MOD_NOREPEAT, VK_I))
        reg_clip = bool(u.RegisterHotKey(None, HOTKEY_CLIP, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_V))
        if not reg_sel and not reg_pal and not reg_ins and not reg_clip:
            return
        try:
            class _MSG(ctypes.Structure):
                _fields_ = [
                    ("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint),
                    ("wParam", ctypes.c_size_t), ("lParam", ctypes.c_ssize_t),
                    ("time", ctypes.c_ulong), ("pt_x", ctypes.c_long), ("pt_y", ctypes.c_long),
                ]
            msg = _MSG()
            while not stop_event.is_set():
                if u.PeekMessageW(ctypes.byref(msg), None, 0x0312, 0x0312, 1):
                    wid = int(msg.wParam)
                    if wid == HOTKEY_PAL:
                        spotlight.toggle()
                    elif wid == HOTKEY_INS:
                        inspector.toggle()
                    elif wid == HOTKEY_CLIP:
                        clip_dialog.toggle()
                    elif wid == HOTKEY_SEL and monitor.state.whisper_enabled:
                        txt = uia_reader.read() or read_uia_selection() or get_clipboard_text()
                        info = classify_auto_selection(txt, source="manual")
                        if info is not None:
                            if info.urgent:
                                _pulse_cursor_for_whisper(info.glyph, 3.8)
                            whisper.show(info.message, glyph=info.glyph, duration_s=3.6 if info.urgent else 2.8, force=True)
                            if info.is_link:
                                _run_link_xray_async(txt)
                        else:
                            whisper.show("nothing highlighted", GLYPH_OK, duration_s=2.0, force=True)
                stop_event.wait(0.10)
        finally:
            for reg_ok, hid in ((reg_sel, HOTKEY_SEL), (reg_pal, HOTKEY_PAL), (reg_ins, HOTKEY_INS), (reg_clip, HOTKEY_CLIP)):
                if reg_ok:
                    try:
                        u.UnregisterHotKey(None, hid)
                    except Exception:
                        pass

    def _auto_reload_loop() -> None:
        if not auto_reload:
            return
        last_warn_sig = ""
        while not stop_event.is_set():
            try:
                mode = get_power_mode()
                stop_event.wait(15.0 if mode == MODE_SLEEP else 10.0 if mode == MODE_QUIET else 5.0)
                if stop_event.is_set():
                    return
                cur_sig = compute_code_signature()
                if not cur_sig or cur_sig == start_code_sig:
                    continue
                # Debounce multi-file edits cleanly
                stop_event.wait(0.8)
                if stop_event.is_set():
                    return
                settled_sig = compute_code_signature()
                if settled_sig != cur_sig:
                    continue
                ok, err = validate_python_sources()
                if not ok:
                    if settled_sig != last_warn_sig:
                        last_warn_sig = settled_sig
                        whisper.show(f"syntax err · {err[:18]}", GLYPH_WARN, duration_s=3.4, force=True)
                    continue
                # Decide whether to keep UI open or stay silently in tray on reload
                relaunch_args: list[str] = []
                if use_cmd:
                    relaunch_args.append("--cmd")
                elif use_tk_ui:
                    relaunch_args.append("--tk")
                if no_tray:
                    relaunch_args.append("--no-tray")
                if not use_cmd and not use_tk_ui:
                    try:
                        if native_win_ref:
                            had_ui = native_win_ref[0].is_visible
                        else:
                            from .studio_server import has_visible_studio_window
                            proc = studio_proc_ref.get("proc")
                            had_ui = has_visible_studio_window() or (proc is not None and proc.poll() is None)
                    except Exception:
                        had_ui = True
                    if not had_ui:
                        relaunch_args.append("--tray")
                reload_state["args"] = relaunch_args
                reload_state["requested"] = True
                whisper.show("auto-updating code...", GLYPH_OK, duration_s=1.6, force=True)
                time.sleep(0.25)
                _request_quit()
                return
            except Exception as exc:
                try:
                    import traceback
                    from .config import LOGS_DIR
                    LOGS_DIR.mkdir(parents=True, exist_ok=True)
                    with (LOGS_DIR / "runtime_errors.log").open("a", encoding="utf-8") as f:
                        f.write(f"\n[AutoReload]\n{''.join(traceback.format_exception(exc))}\n")
                except OSError:
                    pass
                stop_event.wait(5.0)

    # Optional randomized [SIM] attack drill loop (5-15s random interval, varying intensity; OFF by default)
    def _sim_loop_worker() -> None:
        import random

        while not stop_event.is_set():
            if not sim_loop["enabled"]:
                stop_event.wait(0.6)
                continue
            now = time.time()
            if sim_loop["next_at"] > 0 and now >= sim_loop["next_at"]:
                # Schedule next random 5-15s hit immediately
                delay = random.uniform(5.0, 15.0)
                sim_loop["next_at"] = now + delay
                # Quick scan beat -> randomized severity hit!
                scan_flash["until"] = now + 0.55
                def _fire_drill() -> None:
                    if not sim_loop["enabled"] or stop_event.is_set():
                        return
                    _, w_txt, lvl_key, pulse_s = monitor.inject_random_sim_drill()
                    if lvl_key in ("high", "critical"):
                        danger_flash["until"] = time.time() + pulse_s
                        glyph = GLYPH_TOR if "tor" in w_txt else GLYPH_ROUTER if "router" in w_txt else GLYPH_SCAN if "scan" in w_txt else GLYPH_WARN
                    elif lvl_key == "medium":
                        danger_flash["until"] = time.time() + pulse_s
                        glyph = GLYPH_SCAN
                    else:
                        scan_flash["until"] = time.time() + pulse_s
                        glyph = GLYPH_WARN
                    whisper.show(w_txt, glyph=glyph, duration_s=min(4.8, pulse_s), force=True)
                threading.Timer(0.55, _fire_drill).start()
            stop_event.wait(0.4)

    threading.Thread(target=_monitor_loop, daemon=True, name="cursor-me-poller").start()
    threading.Thread(target=_cursor_watch_loop, daemon=True, name="cursor-me-cursor-watch").start()
    threading.Thread(target=_selection_watch_loop, daemon=True, name="cursor-me-sel-watch").start()
    threading.Thread(target=_paste_intent_watch_loop, daemon=True, name="cursor-me-paste-watch").start()
    threading.Thread(target=_drag_select_watch_loop, daemon=True, name="cursor-me-drag-watch").start()
    threading.Thread(target=_downloads_watch_loop, daemon=True, name="cursor-me-dl-watch").start()
    threading.Thread(target=_sim_loop_worker, daemon=True, name="cursor-me-sim-loop").start()
    threading.Thread(target=_hotkey_loop, daemon=True, name="cursor-me-hotkey").start()
    if auto_reload:
        threading.Thread(target=_auto_reload_loop, daemon=True, name="cursor-me-autoreload").start()

    try:
        if studio_server is not None:
            if native_win is not None:
                ok_wv = native_win.run_blocking()
                if not ok_wv:
                    # Graceful fallback only if WebView2 fails on a stripped Windows PC
                    native_win_ref.clear()
                    if not start_in_tray:
                        proc = launch_studio_window(studio_server.url)
                        studio_proc_ref["proc"] = proc
                        if proc is None:
                            gui_app = CursorMeDesktopApp(
                                get_snapshot=monitor.get_snapshot,
                                on_crawl=monitor.trigger_lan_crawl,
                                on_heal=_heal_with_flash,
                                on_trust=_trust_with_flash,
                                on_joke=monitor.drop_joke,
                                on_toggle_lockdown=_toggle_lockdown,
                                on_toggle_cursor_glow=_toggle_cursor_glow,
                                on_toggle_overlay=_toggle_whisper,
                                on_toggle_animate=_toggle_animate,
                                on_toggle_mute=monitor.toggle_mute,
                                get_prefs=_get_prefs,
                                on_quit=_request_quit,
                            )
                            gui_ref.append(gui_app)
                            gui_app.run_blocking(stop_flag=stop_event.is_set)
                            return 0
                    while not stop_event.is_set():
                        stop_event.wait(0.5)
            else:
                if not start_in_tray:
                    proc = open_studio_fn() if open_studio_fn else launch_studio_window(studio_server.url)
                    if proc is None:
                        gui_app = CursorMeDesktopApp(
                            get_snapshot=monitor.get_snapshot,
                            on_crawl=monitor.trigger_lan_crawl,
                            on_heal=_heal_with_flash,
                            on_trust=_trust_with_flash,
                            on_joke=monitor.drop_joke,
                            on_toggle_lockdown=_toggle_lockdown,
                            on_toggle_cursor_glow=_toggle_cursor_glow,
                            on_toggle_overlay=_toggle_whisper,
                            on_toggle_animate=_toggle_animate,
                            on_toggle_mute=monitor.toggle_mute,
                            get_prefs=_get_prefs,
                            on_quit=_request_quit,
                        )
                        gui_ref.append(gui_app)
                        gui_app.run_blocking(stop_flag=stop_event.is_set)
                        return 0
                while not stop_event.is_set():
                    stop_event.wait(0.5)
        elif gui_app is not None:
            gui_app.run_blocking(stop_flag=stop_event.is_set)
        else:
            tui = CursorMeTUI(
                get_snapshot=monitor.get_snapshot,
                on_crawl=monitor.trigger_lan_crawl,
                on_heal=_heal_with_flash,
                on_trust=_trust_with_flash,
                on_joke=monitor.drop_joke,
                on_toggle_mute=monitor.toggle_mute,
                on_hide_to_tray=lambda: hide_console(),
                on_quit=_request_quit,
                on_toggle_lockdown=_toggle_lockdown,
                tray_enabled=tray_started,
            )
            tui.run(
                stop_flag=stop_event.is_set,
                is_visible=(is_console_visible if (tray_started and os.name == "nt") else None),
            )
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        stop_event.set()
        cursor.stop()  # ALWAYS restores stock Windows cursor!
        wheel_cycler.stop()
        uia_reader.stop()
        whisper.stop()
        if studio_server is not None:
            studio_server.stop()
        if reload_state["requested"]:
            try:
                from .studio_server import close_studio_windows
                close_studio_windows()
            except Exception:
                pass
        if tray_ref:
            tray_ref[0].stop()
        if use_cmd and os.name == "nt" and start_in_tray:
            show_console()
        monitor.close()
        clear_instance_info(os.getpid())
        if instance_lock is not None:
            instance_lock.release()
        if reload_state["requested"]:
            spawn_reloaded_process(reload_state["args"])

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cursor.me",
        description="cursor.me — Studio Glass network guardian with stealth cursor sheen & mono whispers.",
    )
    parser.add_argument("--cmd", action="store_true", help="Use classic CMD dashboard.")
    parser.add_argument("--tk", action="store_true", help="Use fallback Tkinter desktop window.")
    parser.add_argument("--tray", action="store_true", help="Start hidden in the taskbar tray.")
    parser.add_argument("--no-tray", action="store_true", help="Run without tray icon.")
    parser.add_argument("--crawl", action="store_true", help="Run immediate polite /24 LAN sweep on launch.")
    parser.add_argument("--lockdown", action="store_true", help="Enable Windows Firewall Lockdown (Admin).")
    parser.add_argument("--demo", action="store_true", help="Preview simulated [SIM] threats & cursor whispers.")
    parser.add_argument("--no-reload", action="store_true", help="Disable live code auto-reload watcher.")
    parser.add_argument("--wait-lock", action="store_true", help="Internal: wait briefly for previous instance handoff.")
    parser.add_argument("--check", action="store_true", help="Quick headless diagnostic and exit.")
    parser.add_argument("--preview", metavar="FILE", help="Open quick monospace security preview for FILE.")
    parser.add_argument("--restore-cursor", action="store_true", help="Immediately restore stock Windows cursor.")
    parser.add_argument("--install-theme", action="store_true", help="Install & apply bundled MacOS Pack cursor theme.")
    parser.add_argument("--restore-theme", action="store_true", help="Restore previous cursor theme backed up before install.")
    parser.add_argument("--export-icon", metavar="DIR", help="Export tray mask PNG previews.")
    parser.add_argument("--export-gif", metavar="DIR", help="Export animated tray icon GIFs.")
    parser.add_argument("--preview-bubble", metavar="DIR", help="Export bubble preview PNGs.")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    _enable_dpi_awareness()
    _force_utf8_console()
    args = build_parser().parse_args(argv)
    if args.export_icon:
        target = Path(args.export_icon)
        target.mkdir(parents=True, exist_ok=True)
        for level in ThreatLevel:
            render_cursor_me_icon(level, size=128).save(target / f"cursor.me_{level.value.lower().replace(' ', '_')}.png")
        return 0
    if args.export_gif:
        target = Path(args.export_gif)
        target.mkdir(parents=True, exist_ok=True)
        for state in (STATE_CHILL, STATE_SUS, STATE_SPICY, STATE_MAX, STATE_CRAWLING, STATE_HEALING):
            frames = render_animation_frames(state, size=128)
            _, interval_s = get_animation_spec(state)
            frames[0].save(
                target / f"cursor.me_{state.lower().replace(' ', '_')}.gif",
                save_all=True, append_images=frames[1:], duration=int(round(interval_s * 1000)),
                loop=0, disposal=2, transparency=0,
            )
        return 0
    if args.preview_bubble:
        target = Path(args.preview_bubble)
        target.mkdir(parents=True, exist_ok=True)
        render_overlay_preview(str(target / "bubble_good.png"), "cursor.me", "Quiet watch active.", mood="good")
        return 0
    if args.preview:
        return run_quick_preview(args.preview)
    if args.restore_cursor:
        if os.name == "nt":
            ctypes.windll.user32.SystemParametersInfoW(0x0057, 0, None, 0)
        print("Restored stock Windows cursor.")
        return 0
    if args.install_theme:
        from .theme_installer import install_macos_cursor_theme
        ok, msg = install_macos_cursor_theme()
        print(msg)
        return 0 if ok else 1
    if args.restore_theme:
        from .theme_installer import restore_previous_cursor_theme
        ok, msg = restore_previous_cursor_theme()
        print(msg)
        return 0 if ok else 1
    if args.check:
        return run_check(crawl=args.crawl)

    # Strict single-instance guard: reuse running instance if code is current,
    # or cleanly replace it if newer code is on disk.
    lock = SingleInstanceLock()
    wait_s = 3.5 if args.wait_lock else 0.0
    if not lock.try_acquire(wait_s=wait_s):
        existing = read_instance_info()
        cur_sig = compute_code_signature()
        if existing and existing.get("code_sig") != cur_sig:
            request_existing_instance_quit(existing, timeout_s=3.5)
            if not lock.try_acquire(wait_s=2.5):
                return 0
        else:
            url = str(existing.get("url") or "")
            if url and not args.tray:
                launch_studio_window(url)
            return 0

    return run_interactive(
        use_cmd=args.cmd,
        use_tk_ui=args.tk,
        start_in_tray=args.tray,
        no_tray=args.no_tray,
        demo=args.demo,
        crawl_on_start=args.crawl,
        lockdown_on_start=args.lockdown,
        auto_reload=(not args.no_reload and not getattr(sys, "frozen", False)),
        instance_lock=lock,
    )
