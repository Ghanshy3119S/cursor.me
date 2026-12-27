"""Persistent trust store and structured JSONL event logger."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import DATA_DIR, LOG_FILE, LOG_MAX_BYTES, LOGS_DIR, STATE_FILE
from .models import Alert
from .vendors import normalize_mac


class StateStore:
    """Thread-safe JSON persistence for trusted devices, ports, baselines, and prefs."""

    def __init__(self, path: Path = STATE_FILE) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.data: dict[str, Any] = self._default_state()
        self.load()

    @staticmethod
    def _default_state() -> dict[str, Any]:
        return {
            "trusted_devices": {},  # mac -> label
            "trusted_ports": [],  # list[int]
            "trusted_processes": [],  # list[str lowercase]
            "trusted_remote_ips": [],  # list[str]
            "baseline_gateway_mac": {},  # gateway_ip -> mac
            "baseline_dns": [],  # list[str]
            "known_macs": {},  # mac -> {vendor, first_seen, last_seen}
            "muted": False,
            "animate_tray": True,
            "overlay_enabled": True,
            "window_watch_enabled": True,
            "cursor_glow_enabled": True,
            "cursor_mode": "events",
            "cursor_all_types": True,
            "cursor_style": "comet",
            "cursor_fps": 30,
            "whisper_enabled": True,
            "whisper_style": "chip",
            "selection_whisper_enabled": True,
            "auto_clean_links": True,
            "link_xray": True,
            "downloads_sentinel": True,
            "auto_solve_enabled": True,
            "paste_intent_enabled": True,
            "wheel_clip_enabled": True,
            "wheel_clip_trigger": "alt",
            "wheel_clip_autopaste": True,
        }

    def load(self) -> None:
        with self._lock:
            if not self.path.exists():
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    merged = self._default_state()
                    merged.update(raw)
                    self.data = merged
            except (OSError, json.JSONDecodeError):
                # Keep default state if file is unreadable/corrupt
                pass

    def save(self) -> None:
        with self._lock:
            self._save_unlocked()

    def _save_unlocked(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass

    @property
    def muted(self) -> bool:
        with self._lock:
            return bool(self.data.get("muted", False))

    def set_muted(self, muted: bool) -> None:
        with self._lock:
            self.data["muted"] = bool(muted)
            self._save_unlocked()

    @property
    def animate_tray(self) -> bool:
        with self._lock:
            return bool(self.data.get("animate_tray", True))

    def set_animate_tray(self, enabled: bool) -> None:
        with self._lock:
            self.data["animate_tray"] = bool(enabled)
            self._save_unlocked()

    @property
    def overlay_enabled(self) -> bool:
        with self._lock:
            return bool(self.data.get("overlay_enabled", True))

    def set_overlay_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.data["overlay_enabled"] = bool(enabled)
            self._save_unlocked()

    @property
    def window_watch_enabled(self) -> bool:
        with self._lock:
            return bool(self.data.get("window_watch_enabled", True))

    def set_window_watch_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.data["window_watch_enabled"] = bool(enabled)
            self._save_unlocked()

    @property
    def cursor_glow_enabled(self) -> bool:
        with self._lock:
            return bool(self.data.get("cursor_glow_enabled", True))

    def set_cursor_glow_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.data["cursor_glow_enabled"] = bool(enabled)
            self._save_unlocked()

    @property
    def cursor_mode(self) -> str:
        with self._lock:
            val = str(self.data.get("cursor_mode", "events") or "events").strip().lower()
            return val if val in ("events", "browsers", "always") else "events"

    def set_cursor_mode(self, mode: str) -> None:
        clean = str(mode or "events").strip().lower()
        if clean not in ("events", "browsers", "always"):
            clean = "events"
        with self._lock:
            self.data["cursor_mode"] = clean
            self._save_unlocked()

    @property
    def cursor_all_types(self) -> bool:
        with self._lock:
            return bool(self.data.get("cursor_all_types", True))

    def set_cursor_all_types(self, enabled: bool) -> None:
        with self._lock:
            self.data["cursor_all_types"] = bool(enabled)
            self._save_unlocked()

    @property
    def cursor_style(self) -> str:
        with self._lock:
            return "comet"

    def set_cursor_style(self, style: str) -> None:
        with self._lock:
            self.data["cursor_style"] = "comet"
            self._save_unlocked()

    @property
    def cursor_fps(self) -> int:
        with self._lock:
            val = int(self.data.get("cursor_fps", 30) or 30)
            return val if val in (20, 30, 60) else 30

    def set_cursor_fps(self, fps: int) -> None:
        clean = int(fps) if int(fps) in (20, 30, 60) else 30
        with self._lock:
            self.data["cursor_fps"] = clean
            self._save_unlocked()

    @property
    def whisper_enabled(self) -> bool:
        with self._lock:
            return bool(self.data.get("whisper_enabled", True))

    def set_whisper_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.data["whisper_enabled"] = bool(enabled)
            self._save_unlocked()

    @property
    def whisper_style(self) -> str:
        with self._lock:
            val = str(self.data.get("whisper_style", "chip") or "chip").strip().lower()
            return val if val in ("rail", "chip", "chain", "term", "capsule") else "chip"

    def set_whisper_style(self, style: str) -> None:
        clean = str(style or "chip").strip().lower()
        if clean not in ("rail", "chip", "chain", "term", "capsule"):
            clean = "chip"
        with self._lock:
            self.data["whisper_style"] = clean
            self._save_unlocked()

    @property
    def selection_whisper_enabled(self) -> bool:
        with self._lock:
            return bool(self.data.get("selection_whisper_enabled", True))

    def set_selection_whisper_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.data["selection_whisper_enabled"] = bool(enabled)
            self._save_unlocked()

    @property
    def auto_clean_links(self) -> bool:
        with self._lock:
            return bool(self.data.get("auto_clean_links", True))

    def set_auto_clean_links(self, enabled: bool) -> None:
        with self._lock:
            self.data["auto_clean_links"] = bool(enabled)
            self._save_unlocked()

    @property
    def link_xray(self) -> bool:
        with self._lock:
            return bool(self.data.get("link_xray", True))

    def set_link_xray(self, enabled: bool) -> None:
        with self._lock:
            self.data["link_xray"] = bool(enabled)
            self._save_unlocked()

    @property
    def downloads_sentinel(self) -> bool:
        with self._lock:
            return bool(self.data.get("downloads_sentinel", True))

    def set_downloads_sentinel(self, enabled: bool) -> None:
        with self._lock:
            self.data["downloads_sentinel"] = bool(enabled)
            self._save_unlocked()

    @property
    def auto_solve_enabled(self) -> bool:
        with self._lock:
            return bool(self.data.get("auto_solve_enabled", True))

    def set_auto_solve_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.data["auto_solve_enabled"] = bool(enabled)
            self._save_unlocked()

    @property
    def paste_intent_enabled(self) -> bool:
        with self._lock:
            return bool(self.data.get("paste_intent_enabled", True))

    def set_paste_intent_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.data["paste_intent_enabled"] = bool(enabled)
            self._save_unlocked()

    @property
    def wheel_clip_enabled(self) -> bool:
        with self._lock:
            return bool(self.data.get("wheel_clip_enabled", True))

    def set_wheel_clip_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.data["wheel_clip_enabled"] = bool(enabled)
            self._save_unlocked()

    @property
    def wheel_clip_trigger(self) -> str:
        with self._lock:
            val = str(self.data.get("wheel_clip_trigger", "alt") or "alt").strip().lower()
            return val if val in ("lmb", "alt", "rmb", "shift_alt") else "alt"

    def set_wheel_clip_trigger(self, trigger: str) -> None:
        clean = str(trigger or "alt").strip().lower()
        if clean not in ("lmb", "alt", "rmb", "shift_alt"):
            clean = "alt"
        with self._lock:
            self.data["wheel_clip_trigger"] = clean
            self._save_unlocked()

    @property
    def wheel_clip_autopaste(self) -> bool:
        with self._lock:
            return bool(self.data.get("wheel_clip_autopaste", True))

    def set_wheel_clip_autopaste(self, enabled: bool) -> None:
        with self._lock:
            self.data["wheel_clip_autopaste"] = bool(enabled)
            self._save_unlocked()

    def trust_device(self, mac: str, label: str) -> None:
        norm = normalize_mac(mac)
        if not norm:
            return
        with self._lock:
            self.data.setdefault("trusted_devices", {})[norm] = label or "Trusted Device"
            self._save_unlocked()

    def get_device_label(self, mac: str) -> str | None:
        norm = normalize_mac(mac)
        with self._lock:
            return self.data.get("trusted_devices", {}).get(norm)

    def is_device_trusted(self, mac: str) -> bool:
        norm = normalize_mac(mac)
        with self._lock:
            return norm in self.data.get("trusted_devices", {})

    def record_mac_seen(self, mac: str, vendor: str, ts: float | None = None) -> None:
        norm = normalize_mac(mac)
        if not norm:
            return
        now = ts if ts is not None else time.time()
        with self._lock:
            known = self.data.setdefault("known_macs", {})
            entry = known.get(norm)
            if entry is None:
                known[norm] = {"vendor": vendor, "first_seen": now, "last_seen": now}
            else:
                entry["last_seen"] = now
                if vendor and entry.get("vendor") in ("", "Unknown", "Unknown Vendor"):
                    entry["vendor"] = vendor

    def trust_port(self, port: int) -> None:
        with self._lock:
            ports = set(int(p) for p in self.data.get("trusted_ports", []))
            ports.add(int(port))
            self.data["trusted_ports"] = sorted(ports)
            self._save_unlocked()

    def is_port_trusted(self, port: int) -> bool:
        with self._lock:
            return int(port) in set(int(p) for p in self.data.get("trusted_ports", []))

    def trust_process(self, proc_name: str) -> None:
        name = (proc_name or "").strip().lower()
        if not name:
            return
        with self._lock:
            procs = set(self.data.get("trusted_processes", []))
            procs.add(name)
            self.data["trusted_processes"] = sorted(procs)
            self._save_unlocked()

    def is_process_trusted(self, proc_name: str) -> bool:
        name = (proc_name or "").strip().lower()
        with self._lock:
            return name in set(self.data.get("trusted_processes", []))

    def get_gateway_mac(self, gateway_ip: str) -> str | None:
        with self._lock:
            return self.data.get("baseline_gateway_mac", {}).get(gateway_ip)

    def set_gateway_mac(self, gateway_ip: str, mac: str) -> None:
        if not gateway_ip or not mac:
            return
        with self._lock:
            self.data.setdefault("baseline_gateway_mac", {})[gateway_ip] = normalize_mac(mac)
            self._save_unlocked()

    def get_baseline_dns(self) -> list[str]:
        with self._lock:
            return list(self.data.get("baseline_dns", []))

    def set_baseline_dns(self, dns_servers: list[str]) -> None:
        with self._lock:
            self.data["baseline_dns"] = list(dns_servers)
            self._save_unlocked()


class EventLogger:
    """Append-only JSONL event log with simple size rotation."""

    def __init__(self, path: Path = LOG_FILE, max_bytes: int = LOG_MAX_BYTES) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()

    def log_alert(self, alert: Alert) -> None:
        self.log_event(
            event_type="alert",
            payload={
                "id": alert.id,
                "kind": alert.kind,
                "severity": alert.severity.value,
                "title": alert.title,
                "details": alert.details,
                "quip": alert.quip,
                "entity_key": alert.entity_key,
                "simulated": alert.simulated,
            },
        )

    def log_event(self, event_type: str, payload: dict[str, Any]) -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "type": event_type,
            **payload,
        }
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                if self.path.exists() and self.path.stat().st_size >= self.max_bytes:
                    rotated = self.path.with_suffix(".old.jsonl")
                    os.replace(self.path, rotated)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
            except OSError:
                pass


def ensure_runtime_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
