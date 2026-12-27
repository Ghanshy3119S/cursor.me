"""Direct, safe Windows Service & Process Traffic Control for cursor.me.

Strictly defensive:
- Lists Windows services mapped to their active PIDs & network ports.
- Blocks stopping/modifying core OS boot, firewall, DNS/DHCP, or security services.
- Redacts potential secrets/tokens from command lines inside process inspection.
"""

from __future__ import annotations

import os
import re
import threading
import time
from typing import Any

import psutil

from .friendly import friendly_app_name, friendly_destination
from .netinfo import is_admin, run_hidden_cmd

_SVC_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")
_SECRET_CMD_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{16,}|"
    r"(?:password|passwd|token|secret|apikey|api_key)\s*[=:]\s*\S+)",
    re.IGNORECASE,
)

PROTECTED_SERVICES: set[str] = {
    "rpcss", "dcomlaunch", "lsm", "dhcp", "dnscache", "mpssvc", "bfe", "winmgmt",
    "eventlog", "plugplay", "power", "samss", "lsass", "securityhealthservice",
    "windefend", "nsi", "netprofm", "cryptsvc", "profsvc", "coremessagingregistrar",
    "rpceptmapper", "gpsvc", "schedule", "themes", "audiosrv", "audioendpointbuilder",
    "winhttpautoproxysvc", "wlansvc", "dot3svc", "netman", "nlasvc", "systemeventsbroker",
    "brokerinfrastructure", "staterepository", "wuauserv",
}

PROTECTED_PROCS: set[str] = {
    "system", "idle", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
    "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "winlogon.exe",
    "fontdrvhost.exe", "spoolsv.exe", "msmpeng.exe", "cursor.me.exe",
}


def _redact_cmdline(args: list[str] | str) -> str:
    raw = " ".join(args) if isinstance(args, list) else str(args or "")
    redacted = _SECRET_CMD_RE.sub("[redacted]", raw)
    return redacted[:260]


_SVC_MAP_LOCK = threading.Lock()
_SVC_MAP_CACHE: tuple[float, dict[int, list[str]]] = (0.0, {})


def map_pids_to_services() -> dict[int, list[str]]:
    """Return {pid: [service_name, ...]} on Windows (fresh psutil SCM scan)."""
    out: dict[int, list[str]] = {}
    if os.name != "nt":
        return out
    try:
        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict()
                pid = int(info.get("pid") or 0)
                if pid > 0:
                    out.setdefault(pid, []).append(str(info.get("name") or ""))
            except (psutil.Error, OSError):
                continue
    except Exception:
        pass
    return out


def get_cached_pid_service_map(ttl_s: float = 15.0) -> dict[int, list[str]]:
    """TTL-cached PID->services map (avoids 165ms SCM scans on every 1.5s UI poll)."""
    global _SVC_MAP_CACHE
    now = time.monotonic()
    with _SVC_MAP_LOCK:
        ts, data = _SVC_MAP_CACHE
        if data and (now - ts) < ttl_s:
            return data
    fresh = map_pids_to_services()
    with _SVC_MAP_LOCK:
        _SVC_MAP_CACHE = (now, fresh)
    return fresh


def invalidate_service_map_cache() -> None:
    global _SVC_MAP_CACHE
    with _SVC_MAP_LOCK:
        _SVC_MAP_CACHE = (0.0, {})


def list_services(
    connections: list[Any] | None = None,
    query: str = "",
    active_only: bool = False,
    limit: int = 80,
) -> list[dict[str, Any]]:
    """List Windows services enriched with live network ports & safety flags."""
    if os.name != "nt":
        return []
    pid_ports: dict[int, set[int]] = {}
    pid_ext: dict[int, int] = {}
    for c in (connections or []):
        pid = int(getattr(c, "pid", 0) or 0)
        if pid <= 0:
            continue
        if getattr(c, "is_external", False):
            pid_ext[pid] = pid_ext.get(pid, 0) + 1
        lp = int(getattr(c, "local_port", 0) or 0)
        rp = int(getattr(c, "remote_port", 0) or 0)
        if getattr(c, "direction", "") == "LISTEN" and lp:
            pid_ports.setdefault(pid, set()).add(lp)
        elif rp:
            pid_ports.setdefault(pid, set()).add(rp)

    q = (query or "").strip().lower()
    rows: list[dict[str, Any]] = []
    try:
        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict()
            except (psutil.Error, OSError):
                continue
            name = str(info.get("name") or "")
            disp = str(info.get("display_name") or name)
            status = str(info.get("status") or "unknown").lower()
            start_type = str(info.get("start_type") or "").lower()
            pid = int(info.get("pid") or 0)
            ext_cnt = pid_ext.get(pid, 0) if pid else 0
            ports = sorted(pid_ports.get(pid, set()))[:6] if pid else []
            has_net = bool(ext_cnt or ports)
            if active_only and not has_net and status != "running":
                continue
            if q and q not in name.lower() and q not in disp.lower() and q not in status and q not in str(pid):
                continue
            rows.append({
                "name": name,
                "display_name": disp,
                "status": status,
                "start_type": start_type,
                "pid": pid,
                "ext_links": ext_cnt,
                "ports": ports,
                "has_net": has_net,
                "protected": name.lower() in PROTECTED_SERVICES,
            })
    except Exception:
        return []

    rows.sort(key=lambda r: (0 if r["has_net"] else 1 if r["status"] == "running" else 2, -r["ext_links"], r["display_name"].lower()))
    return rows[: max(10, int(limit))]


def control_service(name: str, op: str) -> tuple[bool, str]:
    """Safely start, stop, or restart a non-protected Windows service (requires Admin)."""
    svc_name = (name or "").strip()
    action = (op or "").strip().lower()
    if not _SVC_NAME_RE.match(svc_name):
        return False, "invalid service name"
    if action not in ("stop", "start", "restart"):
        return False, f"unsupported service action: {action}"
    if svc_name.lower() in PROTECTED_SERVICES and action in ("stop", "restart"):
        return False, f"protected core windows service ({svc_name}) cannot be stopped"
    if os.name != "nt":
        return False, "windows only"
    if not is_admin():
        return False, "administrator permission required to manage services"

    if action == "restart":
        run_hidden_cmd(["sc", "stop", svc_name], timeout=8.0)
        time.sleep(0.8)
        out = run_hidden_cmd(["sc", "start", svc_name], timeout=8.0)
        invalidate_service_map_cache()
        ok = "failed" not in out.lower() and "access is denied" not in out.lower()
        return ok, (f"restarted service {svc_name}" if ok else f"restart failed: {out.strip()[:100]}")

    out = run_hidden_cmd(["sc", action, svc_name], timeout=8.0)
    invalidate_service_map_cache()
    low = out.lower()
    if "access is denied" in low:
        return False, "administrator permission required"
    if "failed" in low and "already" not in low:
        return False, f"service {action} failed: {out.strip()[:100]}"
    return True, f"service {svc_name} -> {action} requested"


def inspect_process_detail(
    pid: int,
    connections: list[Any],
    fw_rules: list[dict[str, Any]],
    geo_map: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return rich process telemetry + connections + linked services for the detail modal."""
    target_pid = int(pid or 0)
    if target_pid <= 0:
        return {"ok": False, "message": "invalid pid"}
    geo = geo_map or {}
    meta: dict[str, Any] = {
        "ok": True,
        "pid": target_pid,
        "ppid": 0,
        "name": "",
        "app": "",
        "exe_path": "",
        "cmdline": "",
        "status": "unknown",
        "cpu_pct": 0.0,
        "rss_mb": 0.0,
        "threads": 0,
        "services": [],
        "is_protected": False,
        "is_fw_blocked": False,
        "fw_rule_id": "",
        "listening_ports": [],
        "connections": [],
    }
    try:
        proc = psutil.Process(target_pid)
        pname = proc.name() or ""
        meta["name"] = pname
        meta["app"] = friendly_app_name(pname)
        meta["ppid"] = int(proc.ppid() or 0)
        meta["status"] = str(proc.status() or "running")
        meta["threads"] = int(proc.num_threads() or 0)
        meta["is_protected"] = pname.lower() in PROTECTED_PROCS or target_pid == os.getpid()
        try:
            meta["exe_path"] = proc.exe() or ""
        except (psutil.AccessDenied, OSError):
            pass
        try:
            meta["cmdline"] = _redact_cmdline(proc.cmdline())
        except (psutil.AccessDenied, OSError):
            meta["cmdline"] = ""
        try:
            meta["rss_mb"] = round((proc.memory_info().rss or 0) / (1024 * 1024), 1)
        except (psutil.AccessDenied, OSError):
            pass
        try:
            meta["cpu_pct"] = round(float(proc.cpu_percent(interval=None) or 0.0), 1)
        except (psutil.AccessDenied, OSError):
            pass
    except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
        meta["status"] = "exited" if isinstance(exc, psutil.NoSuchProcess) else "restricted"

    svc_map = map_pids_to_services()
    meta["services"] = sorted(svc_map.get(target_pid, []))

    exe_low = meta["exe_path"].lower()
    if exe_low:
        for r in fw_rules:
            if r.get("kind") == "app" and str(r.get("target") or "").lower() == exe_low:
                meta["is_fw_blocked"] = True
                meta["fw_rule_id"] = str(r.get("id") or "")
                break

    conns_out = []
    listen_ports = set()
    for c in connections:
        if int(getattr(c, "pid", 0) or 0) != target_pid:
            continue
        if getattr(c, "direction", "") == "LISTEN" and getattr(c, "local_port", 0):
            listen_ports.add(int(c.local_port))
        rip = str(getattr(c, "remote_ip", "") or "")
        rport = int(getattr(c, "remote_port", 0) or 0)
        g = geo.get(rip)
        conns_out.append({
            "proto": str(getattr(c, "proto", "") or ""),
            "direction": str(getattr(c, "direction", "") or ""),
            "local": f"{getattr(c, 'local_ip', '')}:{getattr(c, 'local_port', 0)}",
            "remote_ip": rip or "*",
            "remote_port": rport,
            "host": getattr(c, "remote_host", "") or (friendly_destination(rip, "", rport) if rip else f"listen :{getattr(c, 'local_port', 0)}"),
            "country": f"{g.city}, {g.country_code}" if g else ("local" if not getattr(c, "is_external", False) else ""),
            "org": g.org if g else "",
            "status": str(getattr(c, "status", "") or ""),
            "risk": int(getattr(c, "risk_score", 0) or 0),
            "flag": str(getattr(c, "flag", "") or ""),
        })
    meta["listening_ports"] = sorted(listen_ports)[:20]
    meta["connections"] = sorted(conns_out, key=lambda x: (-x["risk"], x["direction"], x["remote_port"]))[:60]
    return meta
