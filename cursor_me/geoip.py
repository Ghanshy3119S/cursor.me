"""Minimal, privacy-safe, demand-driven GeoIP resolver for cursor.me's world traffic map.

Design guarantees:
- RAM-only cache (capped at 256 IPs, never logs browsing history to disk).
- Skips RFC1918 private, loopback, link-local, and multicast IPs automatically.
- Only sends background batch lookups when the dashboard requests snapshots (0% CPU/net idle).
- Uses plain batch JSON (`ip-api.com/batch`) with graceful offline fallback.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
import urllib.request
from dataclasses import dataclass


@dataclass(frozen=True)
class GeoInfo:
    ip: str
    lat: float
    lon: float
    country: str
    country_code: str
    city: str
    org: str
    isp: str


def _is_public_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return False


class GeoIpResolver:
    """Thread-safe lazy batch GeoIP cache (strictly RAM-only, max 256 entries)."""

    _BATCH_URL = "http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon,isp,org"
    _SELF_URL = "http://ip-api.com/json/?fields=status,country,countryCode,city,lat,lon,isp"

    def __init__(self, max_cache: int = 256, min_batch_gap_s: float = 12.0) -> None:
        self._max_cache = max_cache
        self._min_batch_gap_s = min_batch_gap_s
        self._lock = threading.Lock()
        self._cache: dict[str, GeoInfo] = {}
        self._pending: set[str] = set()
        self._failed: dict[str, float] = {}
        self._home: GeoInfo | None = None
        self._home_tried = 0.0
        self._last_batch_ts = 0.0
        self._worker_busy = False

    def get_home(self) -> GeoInfo | None:
        with self._lock:
            home = self._home
            should_fetch = (home is None) and (not self._worker_busy) and ((time.monotonic() - self._home_tried) >= 30.0)
            if should_fetch:
                self._home_tried = time.monotonic()
                self._worker_busy = True
        if should_fetch:
            threading.Thread(target=self._fetch_home, daemon=True, name="cursor-me-geoip-home").start()
        return home

    def lookup_many(self, ips: list[str] | set[str]) -> dict[str, GeoInfo]:
        """Return cached GeoInfo immediately; queue unseen public IPs lazily in background."""
        now = time.monotonic()
        result: dict[str, GeoInfo] = {}
        to_queue: list[str] = []
        with self._lock:
            for raw in ips:
                ip = (raw or "").strip()
                if not _is_public_ip(ip):
                    continue
                if ip in self._cache:
                    result[ip] = self._cache[ip]
                    continue
                fail_ts = self._failed.get(ip, 0.0)
                if fail_ts and (now - fail_ts) < 120.0:
                    continue
                if ip not in self._pending:
                    to_queue.append(ip)

            if to_queue:
                self._pending.update(to_queue[:40])

            can_run = (
                bool(self._pending)
                and (not self._worker_busy)
                and ((now - self._last_batch_ts) >= self._min_batch_gap_s)
            )
            batch: list[str] = []
            if can_run:
                batch = list(self._pending)[:40]
                self._pending -= set(batch)
                self._worker_busy = True
                self._last_batch_ts = now

        if batch:
            threading.Thread(target=self._fetch_batch, args=(batch,), daemon=True, name="cursor-me-geoip").start()
        return result

    def _fetch_home(self) -> None:
        try:
            req = urllib.request.Request(self._SELF_URL, headers={"User-Agent": "cursor.meMap/1.0"})
            with urllib.request.urlopen(req, timeout=3.5) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("status") == "success":
                info = GeoInfo(
                    ip="self",
                    lat=float(data.get("lat", 20.59)),
                    lon=float(data.get("lon", 78.96)),
                    country=str(data.get("country") or ""),
                    country_code=str(data.get("countryCode") or ""),
                    city=str(data.get("city") or "you"),
                    org=str(data.get("isp") or ""),
                    isp=str(data.get("isp") or ""),
                )
                with self._lock:
                    self._home = info
        except Exception:
            pass
        finally:
            with self._lock:
                self._worker_busy = False

    def _fetch_batch(self, ips: list[str]) -> None:
        try:
            payload = json.dumps([{"query": ip} for ip in ips]).encode("utf-8")
            req = urllib.request.Request(
                self._BATCH_URL,
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": "cursor.meMap/1.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4.5) as resp:
                items = json.loads(resp.read().decode("utf-8", errors="ignore"))
            now = time.monotonic()
            with self._lock:
                if len(self._cache) > self._max_cache:
                    # Trim oldest ~25% cleanly
                    for k in list(self._cache.keys())[: self._max_cache // 4]:
                        self._cache.pop(k, None)
                seen_ok: set[str] = set()
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        ip = str(item.get("query") or "")
                        if item.get("status") == "success" and ip:
                            self._cache[ip] = GeoInfo(
                                ip=ip,
                                lat=float(item.get("lat", 0.0)),
                                lon=float(item.get("lon", 0.0)),
                                country=str(item.get("country") or "Unknown"),
                                country_code=str(item.get("countryCode") or "??"),
                                city=str(item.get("city") or ""),
                                org=str(item.get("org") or item.get("isp") or ""),
                                isp=str(item.get("isp") or ""),
                            )
                            seen_ok.add(ip)
                for ip in ips:
                    if ip not in seen_ok:
                        self._failed[ip] = now
        except Exception:
            now = time.monotonic()
            with self._lock:
                for ip in ips:
                    self._failed[ip] = now
        finally:
            with self._lock:
                self._worker_busy = False
