"""Local loopback-only HTTP server serving cursor.me's Studio Glass desktop window."""

from __future__ import annotations

import json
import mimetypes
import os
import secrets
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import psutil

from .beta_tools import REPORTS_DIR, build_bug_report, check_app_updates, get_about_and_license_info
from .config import BUNDLE_DIR, DATA_DIR
from .friendly import (
    friendly_alert_hint,
    friendly_app_name,
    friendly_destination,
    friendly_device_name,
    friendly_device_status,
    friendly_verdict,
    summarize_apps,
)
from .geoip import GeoIpResolver
from .models import MonitorSnapshot
from .service_ctrl import control_service, get_cached_pid_service_map, inspect_process_detail, list_services

_WEB_UI_DIR = BUNDLE_DIR / "web_ui"

_MIME_OVERRIDES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".ico": "image/x-icon",
    ".svg": "image/svg+xml",
    ".png": "image/png",
}

# Protected Windows system processes that the Stop button refuses to terminate
_PROTECTED_PROCS = {
    "system",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "spoolsv.exe",
    "msmpeng.exe",
}


def find_app_browser() -> str | None:
    """Locate an installed Chromium browser for a zero-chrome native `--app` window."""
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    for cmd in ("msedge", "chrome", "brave"):
        found = shutil.which(cmd)
        if found:
            return found
    return None


def _apply_window_icon_when_ready(ico_path: Path, title_match: str = "cursor.me", timeout_s: float = 8.0) -> None:
    """Stamp the real cursor.me .ico onto the Chromium --app window titlebar & taskbar button."""
    if os.name != "nt" or not ico_path.exists():
        return
    import ctypes

    u = ctypes.windll.user32
    VP = ctypes.c_void_p
    u.LoadImageW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
    u.LoadImageW.restype = VP
    u.SendMessageW.argtypes = [VP, ctypes.c_uint, ctypes.c_size_t, VP]
    u.GetWindowTextW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_int]
    u.IsWindowVisible.argtypes = [VP]
    u.EnumWindows.argtypes = [ctypes.c_void_p, ctypes.c_ssize_t]

    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_int, VP, ctypes.c_ssize_t)
    h_big = u.LoadImageW(None, str(ico_path), 1, u.GetSystemMetrics(11), u.GetSystemMetrics(12), 0x10)
    h_sml = u.LoadImageW(None, str(ico_path), 1, u.GetSystemMetrics(49), u.GetSystemMetrics(50), 0x10)
    if not h_big and not h_sml:
        return
    WM_SETICON = 0x0080
    deadline = time.monotonic() + timeout_s
    applied: set[int] = set()
    buf = ctypes.create_unicode_buffer(128)
    while time.monotonic() < deadline:
        found: list[int] = []

        def _cb(hwnd, _lp):
            if u.IsWindowVisible(hwnd):
                u.GetWindowTextW(hwnd, buf, 128)
                if buf.value.strip().lower() == title_match.lower():
                    found.append(int(hwnd))
            return 1

        u.EnumWindows(WNDENUMPROC(_cb), 0)
        for hw in found:
            if hw not in applied:
                if h_big:
                    u.SendMessageW(VP(hw), WM_SETICON, 1, h_big)
                if h_sml:
                    u.SendMessageW(VP(hw), WM_SETICON, 0, h_sml)
                applied.add(hw)
        if applied:
            return
        time.sleep(0.25)


def has_visible_studio_window() -> bool:
    """Return True if a cursor.me Chromium --app window is currently open on screen."""
    if os.name != "nt":
        return False
    import ctypes

    u = ctypes.windll.user32
    VP = ctypes.c_void_p
    u.GetClassNameW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_int]
    u.GetWindowTextW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_int]
    u.IsWindowVisible.argtypes = [VP]
    cb = ctypes.create_unicode_buffer(256)
    tb = ctypes.create_unicode_buffer(256)
    hit = {"yes": False}
    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_int, VP, ctypes.c_ssize_t)

    def _cb(hw, _lp):
        u.GetClassNameW(hw, cb, 256)
        u.GetWindowTextW(hw, tb, 256)
        if cb.value == "Chrome_WidgetWin_1" and tb.value.strip().lower() == "cursor.me" and u.IsWindowVisible(hw):
            hit["yes"] = True
            return 0
        return 1

    u.EnumWindows(WNDENUMPROC(_cb), 0)
    return hit["yes"]


def close_studio_windows() -> int:
    """Close any stale browser windows using ONLY cursor.me's isolated data/ui_profile dir."""
    profile_marker = str((DATA_DIR / "ui_profile").resolve()).lower()
    closed = 0
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name not in ("brave.exe", "msedge.exe", "chrome.exe"):
                continue
            cmd = " ".join(proc.info.get("cmdline") or []).lower()
            if profile_marker in cmd and "--type=" not in cmd:
                proc.terminate()
                closed += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return closed


def _seed_brave_local_state(profile_dir: Path) -> None:
    """Suppress Brave's first-run P3A analytics infobar inside cursor.me's own ui_profile."""
    ls_path = profile_dir / "Local State"
    data: dict[str, Any] = {}
    try:
        if ls_path.exists():
            loaded = json.loads(ls_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
    except (OSError, ValueError):
        data = {}
    brave_cfg = data.setdefault("brave", {})
    if not isinstance(brave_cfg, dict):
        brave_cfg = {}
        data["brave"] = brave_cfg
    p3a_cfg = brave_cfg.setdefault("p3a", {})
    if not isinstance(p3a_cfg, dict):
        p3a_cfg = {}
        brave_cfg["p3a"] = p3a_cfg
    if p3a_cfg.get("enabled") is False and p3a_cfg.get("notice_acknowledged") is True:
        return
    p3a_cfg["enabled"] = False
    p3a_cfg["notice_acknowledged"] = True
    try:
        tmp = ls_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, ls_path)
    except OSError:
        pass


def launch_studio_window(url: str) -> subprocess.Popen | None:
    """Open the Studio Glass UI in a sleek frameless Chromium `--app` window."""
    browser = find_app_browser()
    if not browser:
        return None
    profile_dir = DATA_DIR / "ui_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)
    # Prevent duplicate orphan dashboard windows piling up across reloads
    close_studio_windows()
    time.sleep(0.15)
    if "brave" in Path(browser).name.lower():
        _seed_brave_local_state(profile_dir)
    args = [
        browser,
        f"--app={url}",
        f"--user-data-dir={profile_dir}",
        "--window-size=980,720",
        "--disable-extensions",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=TranslateUI",
    ]
    try:
        proc = subprocess.Popen(args)
        ico = _WEB_UI_DIR / "cursor_me.ico"
        if ico.exists() and os.name == "nt":
            threading.Thread(
                target=_apply_window_icon_when_ready,
                args=(ico, "cursor.me"),
                daemon=True,
                name="cursor-me-win-icon",
            ).start()
        return proc
    except OSError:
        return None


def _serialize_snapshot(
    snap: MonitorSnapshot,
    prefs: dict[str, Any],
    powers: dict[str, Any] | None = None,
    geo_resolver: GeoIpResolver | None = None,
) -> dict[str, Any]:
    apps = summarize_apps(snap.connections, max_apps=28)
    svc_pid_map = get_cached_pid_service_map()
    app_pids: dict[str, int] = {}
    app_exes: dict[str, str] = {}
    app_svcs: dict[str, list[str]] = {}
    app_listen: dict[str, set[int]] = {}
    for c in snap.connections:
        aname = friendly_app_name(c.process_name)
        low_p = (c.process_name or "").lower()
        if aname not in app_pids and c.pid and low_p not in _PROTECTED_PROCS:
            app_pids[aname] = c.pid
        if aname not in app_pids and c.pid:
            app_pids[aname] = c.pid
        if aname not in app_exes and c.exe_path and low_p not in _PROTECTED_PROCS and low_p not in ("python.exe", "pythonw.exe", "cursor.me.exe"):
            app_exes[aname] = c.exe_path
        if c.pid and c.pid in svc_pid_map:
            cur_s = app_svcs.setdefault(aname, [])
            for sn in svc_pid_map[c.pid]:
                if sn not in cur_s:
                    cur_s.append(sn)
        if c.direction == "LISTEN" and c.local_port:
            app_listen.setdefault(aname, set()).add(int(c.local_port))

    devices = []
    for d in snap.lan_devices[:24]:
        st_lbl, st_key = friendly_device_status(d)
        devices.append(
            {
                "ip": d.ip,
                "mac": d.mac,
                "name": friendly_device_name(d),
                "status": st_lbl,
                "status_key": st_key,
                "is_new": d.status == "NEW",
                "is_gateway": d.is_gateway,
                "is_self": d.is_self,
                "alive": d.alive,
            }
        )

    alerts = []
    for a in snap.alerts[:16]:
        alerts.append(
            {
                "id": a.id,
                "severity": a.severity.value,
                "title": a.title,
                "details": a.details,
                "quip": a.quip,
                "hint": friendly_alert_hint(a.kind),
                "acknowledged": a.acknowledged,
                "simulated": a.simulated,
                "ts": a.timestamp,
            }
        )

    from datetime import datetime
    recent_feed = []
    for item in snap.feed[:8]:
        tag = item.category.lower()
        it_tag = (item.tag or "").lower()
        if it_tag in ("xray", "clean", "select", "clip", "download", "dl", "auto", "fw"):
            lvl = it_tag if it_tag != "download" else "dl"
        else:
            lvl = "warn" if tag in ("medium", "high", "critical") else "ok" if tag == "action" else "note"
        # Strip duplicate quip suffix on warn rows inside compact feed so the line stays crisp
        msg = item.message.split(" — ", 1)[0] if lvl == "warn" else item.message
        recent_feed.append(
            {
                "ts": datetime.fromtimestamp(item.timestamp).strftime("%H:%M:%S"),
                "lvl": lvl,
                "msg": msg[:120],
            }
        )

    # Demand-driven GeoIP world map + detailed "what goes where" traffic report
    ext_ips = {c.remote_ip for c in snap.connections if c.is_external and c.remote_ip}
    geo_map = geo_resolver.lookup_many(ext_ips) if (geo_resolver and ext_ips) else {}
    home_info = geo_resolver.get_home() if geo_resolver else None
    world_home = {
        "lat": round(home_info.lat, 2) if home_info else 20.59,
        "lon": round(home_info.lon, 2) if home_info else 78.96,
        "city": home_info.city if home_info else "local",
        "cc": home_info.country_code if home_info else "PC",
        "isp": home_info.isp if home_info else "",
    }

    arc_groups: dict[tuple[float, float, str], dict[str, Any]] = {}
    country_counts: dict[str, dict[str, Any]] = {}
    traffic_report: list[dict[str, Any]] = []

    # Cross-reference active firewall/divert/autoblock rules so the map shows REAL blocked arcs!
    pw = powers or {}
    blocked_ips = {
        str(r.get("target") or "").split("/", 1)[0].strip()
        for r in (pw.get("fw_rules") or [])
        if r.get("kind") == "ip"
    }
    blocked_ports = {
        str(r.get("target") or "").strip()
        for r in (pw.get("fw_rules") or [])
        if r.get("kind") == "port"
    }
    blocked_domains = {
        str(r.get("target") or "").lower()
        for r in (pw.get("fw_rules") or [])
        if r.get("kind") == "divert"
    } | {str(d).lower() for d in (pw.get("autoblocked_domains") or [])}

    outbound_links = 0
    inbound_links = 0
    blocked_links = 0

    for c in sorted(
        snap.connections,
        key=lambda x: (0 if x.risk_score >= 30 else 1 if x.is_external else 2, x.process_name.lower(), x.remote_port),
    )[:140]:
        aname = friendly_app_name(c.process_name)
        g = geo_map.get(c.remote_ip)
        host_lbl = c.remote_host or friendly_destination(c.remote_ip, c.remote_host, c.remote_port) if c.remote_ip else f"listen :{c.local_port}"
        low_host = (host_lbl or "").lower()
        is_blocked = (
            (c.remote_ip in blocked_ips)
            or (str(c.remote_port) in blocked_ports)
            or (str(c.local_port) in blocked_ports)
            or any(bd and bd in low_host for bd in blocked_domains)
        )
        if c.is_external:
            if c.direction == "INBOUND":
                inbound_links += 1
            else:
                outbound_links += 1
        if is_blocked:
            blocked_links += 1
        skey = "danger" if (is_blocked or c.risk_score >= 55 or c.is_risky_path) else "warn" if (c.risk_score >= 20 or c.flag) else "ok"
        verdict = "blocked" if is_blocked else (c.flag or ("risky" if skey == "danger" else "check" if skey == "warn" else "ok"))
        traffic_report.append(
            {
                "app": aname,
                "proc": c.process_name,
                "pid": int(c.pid or 0),
                "proto": c.proto,
                "local": f"{c.local_ip}:{c.local_port}",
                "remote_ip": c.remote_ip or "*",
                "remote_port": int(c.remote_port or 0),
                "host": host_lbl,
                "org": g.org if g else (c.service_label or ""),
                "city": g.city if g else "",
                "cc": g.country_code if g else ("LAN" if not c.is_external and c.remote_ip else ""),
                "country": g.country if g else ("Local Network" if not c.is_external and c.remote_ip else ""),
                "status": c.status,
                "direction": c.direction,
                "verdict": verdict,
                "safety_key": skey,
                "is_external": bool(c.is_external),
                "is_blocked": bool(is_blocked),
            }
        )
        if c.is_external and g:
            ckey = g.country_code or "??"
            ce = country_counts.get(ckey)
            if ce is None:
                ce = {"cc": ckey, "country": g.country or ckey, "links": 0, "orgs": set()}
                country_counts[ckey] = ce
            ce["links"] += 1
            if g.org:
                ce["orgs"].add(g.org[:24])

            akey = (round(g.lat, 1), round(g.lon, 1), ckey)
            ae = arc_groups.get(akey)
            if ae is None:
                ae = {
                    "lat": round(g.lat, 2),
                    "lon": round(g.lon, 2),
                    "city": g.city or g.country,
                    "cc": ckey,
                    "country": g.country,
                    "links": 0,
                    "apps": set(),
                    "orgs": set(),
                    "ports": set(),
                    "direction": c.direction or "OUTBOUND",
                    "sample_ip": f"{c.remote_ip}:{c.remote_port}",
                    "host": host_lbl,
                    "state_key": skey,
                    "is_blocked": bool(is_blocked),
                    "is_sim": False,
                }
                arc_groups[akey] = ae
            ae["links"] += 1
            ae["apps"].add(aname.lower())
            if c.remote_port:
                ae["ports"].add(int(c.remote_port))
            if c.direction == "INBOUND":
                ae["direction"] = "INBOUND"
            if is_blocked:
                ae["is_blocked"] = True
            if g.org:
                ae["orgs"].add(g.org[:26])
            if skey == "danger" or (skey == "warn" and ae["state_key"] == "ok"):
                ae["state_key"] = skey

    # Map active [SIM] drill alerts onto distinct demo world coordinates so the map reacts to intensity!
    sim_coords = {
        "bad_site":        (55.75, 37.61, "SIM", "paypa1.example", "danger"),
        "tor_detected":    (52.52, 13.40, "SIM", "tor-node:9050",  "danger"),
        "arp_spoof":       (39.90, 116.4, "SIM", "gw-spoof.drill", "danger"),
        "port_scan":       (40.71, -74.0, "SIM", "198.51.100.42",  "danger"),
        "suspicious_port": (51.50, -0.12, "SIM", "198.51.100.18",  "warn"),
        "download_risk":   (35.68, 139.7, "SIM", "invoice.pdf.exe","warn"),
        "http_link":       (1.35,  103.8, "SIM", "free-gifts.ex",  "warn"),
    }
    for a in snap.alerts:
        if not (a.simulated and not a.acknowledged):
            continue
        spec = sim_coords.get(a.kind)
        if spec:
            lat, lon, cc, label, sk = spec
            arc_groups[(round(lat, 1), round(lon, 1), cc)] = {
                "lat": lat,
                "lon": lon,
                "city": f"drill · {a.severity.value.lower()}",
                "cc": cc,
                "country": "Simulated Drill",
                "links": 3 if sk == "danger" else 1,
                "apps": {"[sim] drill"},
                "orgs": {label},
                "ports": {9050 if a.kind == "tor_detected" else 443},
                "direction": "INBOUND" if a.kind == "port_scan" else "OUTBOUND",
                "sample_ip": label,
                "host": label,
                "state_key": sk,
                "is_blocked": bool(a.kind == "tor_detected"),
                "is_sim": True,
            }

    world_arcs = [
        {
            **v,
            "apps": sorted(v["apps"])[:4],
            "orgs": sorted(v["orgs"])[:2],
            "ports": sorted(v.get("ports", set()))[:4],
        }
        for v in sorted(arc_groups.values(), key=lambda x: (-x["links"], x["cc"]))[:28]
    ]
    world_stats = {
        "outbound": outbound_links,
        "inbound": inbound_links,
        "blocked": blocked_links,
        "total_kbps": round(snap.download_kbps + snap.upload_kbps, 1),
        "lockdown": bool(snap.lockdown_active),
    }
    country_summary = [
        {
            "cc": v["cc"],
            "country": v["country"],
            "links": v["links"],
            "orgs": sorted(v["orgs"])[:3],
        }
        for v in sorted(country_counts.values(), key=lambda x: -x["links"])[:8]
    ]

    return {
        "threat_level": snap.threat_level.value,
        "verdict": friendly_verdict(snap.threat_level, snap.active_alert_count, snap.crawling),
        "healing_factor": round(snap.healing_factor, 1),
        "download_kbps": round(snap.download_kbps, 1),
        "upload_kbps": round(snap.upload_kbps, 1),
        "download_history": [round(v, 1) for v in snap.download_history[-32:]],
        "upload_history": [round(v, 1) for v in snap.upload_history[-32:]],
        "wifi_count": len([d for d in snap.lan_devices if d.alive]),
        "apps_count": len(apps),
        "active_alert_count": snap.active_alert_count,
        "total_connections": snap.total_connections,
        "external_connections": snap.external_connections,
        "local_ip": snap.net_context.local_ip,
        "gateway_ip": snap.net_context.gateway_ip,
        "dns_servers": snap.net_context.dns_servers,
        "elevated_admin": snap.elevated_admin,
        "lockdown_active": snap.lockdown_active,
        "crawling": snap.crawling,
        "cursor_status": snap.cursor_status,
        "cursor_state_key": snap.cursor_state_key,
        "latest_quote": snap.feed[0].message if snap.feed else "quiet watch active",
        "recent_feed": recent_feed,
        "apps": [
            {
                "name": a.app_name,
                "targets": a.targets,
                "links": a.link_count,
                "safety": a.safety_label,
                "safety_key": a.safety_key,
                "pid": app_pids.get(a.app_name, 0),
                "exe_path": app_exes.get(a.app_name, ""),
                "services": app_svcs.get(a.app_name, [])[:3],
                "listen_ports": sorted(app_listen.get(a.app_name, set()))[:4],
                "can_stop": app_pids.get(a.app_name, 0) > 0 and snap.elevated_admin and bool(app_exes.get(a.app_name, "")),
            }
            for a in apps
        ],
        "devices": devices,
        "alerts": alerts,
        "prefs": prefs,
        "powers": powers or {},
        "world_home": world_home,
        "world_arcs": world_arcs,
        "world_stats": world_stats,
        "country_summary": country_summary,
        "traffic_report": traffic_report,
    }


def _safe_terminate_pid(pid: int) -> tuple[bool, str, dict[str, Any] | None]:
    if pid <= 4 or pid == os.getpid():
        return False, "Refused to stop system or cursor.me process.", None
    try:
        proc = psutil.Process(pid)
        pname = proc.name() or ""
        if pname.lower() in _PROTECTED_PROCS:
            return False, f"Protected Windows process ({pname}) cannot be stopped here.", None
        try:
            exe = proc.exe() or ""
        except (psutil.AccessDenied, OSError):
            exe = ""
        proc.terminate()
        try:
            proc.wait(timeout=2.5)
        except psutil.TimeoutExpired:
            proc.kill()
        meta = {"name": friendly_app_name(pname), "proc": pname, "exe_path": exe, "ts": time.time()} if exe else None
        return True, f"Stopped {pname} (PID {pid}).", meta
    except psutil.AccessDenied:
        return False, "Need Administrator permission to stop that process.", None
    except psutil.NoSuchProcess:
        return True, "Process already exited.", None
    except Exception as exc:
        return False, str(exc), None


class StudioServer:
    """Loopback-only API & static UI host secured with a random per-launch CSRF token."""

    def __init__(
        self,
        get_snapshot: Callable[[], MonitorSnapshot],
        get_prefs: Callable[[], dict[str, Any]],
        dispatch_action: Callable[[str, dict[str, Any]], dict[str, Any]],
        get_powers: Callable[[], dict[str, Any]] | None = None,
        license_store: Any = None,
    ) -> None:
        self._get_snapshot = get_snapshot
        self._get_prefs = get_prefs
        self._dispatch_action = dispatch_action
        self._get_powers = get_powers or (lambda: {})
        self._license_store = license_store
        self._token = secrets.token_urlsafe(24)
        self._geo = GeoIpResolver()
        self._recent_stopped: list[dict[str, Any]] = []
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?t={self._token}"

    @property
    def token(self) -> str:
        return self._token

    def start(self) -> int:
        server_ref = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return  # Silent

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def _check_token(self) -> bool:
                tok = self.headers.get("X-CM-Token", "")
                return secrets.compare_digest(tok, server_ref._token)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                route = parsed.path

                if route == "/api/state":
                    if not self._check_token():
                        self._send_json(403, {"error": "forbidden"})
                        return
                    snap = server_ref._get_snapshot()
                    prefs = server_ref._get_prefs()
                    powers = server_ref._get_powers()
                    payload = _serialize_snapshot(snap, prefs, powers, geo_resolver=server_ref._geo)
                    payload["recent_stopped"] = list(server_ref._recent_stopped[:5])
                    if server_ref._license_store is not None:
                        payload["license"] = server_ref._license_store.get_status()
                    self._send_json(200, payload)
                    return

                if route == "/api/services":
                    if not self._check_token():
                        self._send_json(403, {"error": "forbidden"})
                        return
                    from urllib.parse import parse_qs
                    qs = parse_qs(parsed.query)
                    q = (qs.get("q") or [""])[0]
                    act_only = (qs.get("active") or ["0"])[0] == "1"
                    snap = server_ref._get_snapshot()
                    self._send_json(200, {"services": list_services(snap.connections, query=q, active_only=act_only)})
                    return

                if route == "/api/about":
                    if not self._check_token():
                        self._send_json(403, {"error": "forbidden"})
                        return
                    snap = server_ref._get_snapshot()
                    self._send_json(200, get_about_and_license_info(server_ref._license_store, elevated_admin=snap.elevated_admin))
                    return

                if route == "/api/process":
                    if not self._check_token():
                        self._send_json(403, {"error": "forbidden"})
                        return
                    from urllib.parse import parse_qs
                    qs = parse_qs(parsed.query)
                    pid = int((qs.get("pid") or ["0"])[0] or 0)
                    snap = server_ref._get_snapshot()
                    pw = server_ref._get_powers()
                    ext_ips = {c.remote_ip for c in snap.connections if c.pid == pid and c.is_external and c.remote_ip}
                    geo_map = server_ref._geo.lookup_many(ext_ips) if ext_ips else {}
                    self._send_json(200, inspect_process_detail(pid, snap.connections, pw.get("fw_rules") or [], geo_map=geo_map))
                    return

                # Serve static UI files strictly from web_ui/
                if route in ("/", "/index.html"):
                    target = _WEB_UI_DIR / "index.html"
                else:
                    rel = route.lstrip("/")
                    if ".." in rel or "\\" in rel:
                        self.send_error(403)
                        return
                    target = (_WEB_UI_DIR / rel).resolve()
                    if not str(target).startswith(str(_WEB_UI_DIR.resolve())):
                        self.send_error(403)
                        return
                if not target.is_file():
                    self.send_error(404)
                    return
                ctype = _MIME_OVERRIDES.get(target.suffix.lower()) or mimetypes.guess_type(str(target))[0] or "application/octet-stream"
                data = target.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self) -> None:
                if not self._check_token():
                    self._send_json(403, {"error": "forbidden"})
                    return
                parsed = urlparse(self.path)
                length = min(int(self.headers.get("Content-Length", "0") or 0), 8192)
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8"))
                    if not isinstance(body, dict):
                        body = {}
                except json.JSONDecodeError:
                    body = {}

                if parsed.path == "/api/action":
                    name = str(body.get("action", ""))
                    res = server_ref._dispatch_action(name, body)
                    self._send_json(200, res)
                    return

                if parsed.path == "/api/kill":
                    pid = int(body.get("pid", 0) or 0)
                    ok, msg, meta = _safe_terminate_pid(pid)
                    if ok and meta:
                        server_ref._recent_stopped = [m for m in server_ref._recent_stopped if m.get("exe_path") != meta["exe_path"]]
                        server_ref._recent_stopped.insert(0, meta)
                        server_ref._recent_stopped = server_ref._recent_stopped[:5]
                    self._send_json(200, {"ok": ok, "message": msg})
                    return

                if parsed.path == "/api/service":
                    svc_name = str(body.get("name", ""))
                    op = str(body.get("op", "stop"))
                    ok, msg = control_service(svc_name, op)
                    self._send_json(200, {"ok": ok, "message": msg})
                    return

                if parsed.path == "/api/open_folder":
                    exe = str(body.get("exe_path", "")).strip()
                    p = Path(exe)
                    if exe and p.is_file() and os.name == "nt":
                        try:
                            subprocess.Popen(["explorer.exe", f"/select,{p}"])
                            self._send_json(200, {"ok": True, "message": f"opened folder for {p.name}"})
                            return
                        except OSError:
                            pass
                    self._send_json(200, {"ok": False, "message": "executable path not available"})
                    return

                if parsed.path == "/api/check_update":
                    self._send_json(200, check_app_updates())
                    return

                if parsed.path == "/api/bug_report":
                    snap = server_ref._get_snapshot()
                    res = build_bug_report(
                        summary=str(body.get("summary", "")),
                        steps=str(body.get("steps", "")),
                        area=str(body.get("area", "general")),
                        severity=str(body.get("severity", "normal")),
                        include_logs=bool(body.get("include_logs", True)),
                        snap=snap,
                        license_store=server_ref._license_store,
                    )
                    self._send_json(200, res)
                    return

                if parsed.path == "/api/open_reports":
                    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
                    if os.name == "nt":
                        try:
                            subprocess.Popen(["explorer.exe", str(REPORTS_DIR)])
                            self._send_json(200, {"ok": True, "message": "opened reports folder"})
                            return
                        except OSError:
                            pass
                    self._send_json(200, {"ok": False, "message": str(REPORTS_DIR)})
                    return

                if parsed.path == "/api/license":
                    store = server_ref._license_store
                    if store is None:
                        self._send_json(200, {"ok": False, "message": "licensing store unavailable"})
                        return
                    op = str(body.get("op", "")).strip().lower()
                    if op == "sign_in":
                        ok, msg = store.sign_in(str(body.get("email", "")), str(body.get("name", "")), str(body.get("key", "")))
                    elif op == "activate":
                        ok, msg = store.activate_key(str(body.get("key", "")), str(body.get("email", "")))
                    elif op == "trial":
                        ok, msg = store.start_trial(str(body.get("email", "")))
                    elif op == "community":
                        ok, msg = store.start_community()
                    elif op == "finish_guide":
                        store.set_onboarding_completed(True)
                        ok, msg = True, "guide completed"
                    elif op == "reset_guide":
                        store.set_onboarding_completed(False)
                        ok, msg = True, "reopening quick guide"
                    elif op == "sign_out":
                        store.sign_out()
                        ok, msg = True, "signed out"
                    else:
                        ok, msg = False, f"unknown license action: {op}"
                    self._send_json(200, {"ok": ok, "message": msg, "license": store.get_status()})
                    return

                self.send_error(404)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, daemon=True, name="cursor-me-studio-api"
        )
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
