"""Real-time network & LAN monitor with defensive threat heuristics for cursor.me."""

from __future__ import annotations

import statistics
import threading
import time
import uuid
from collections import deque
from typing import Callable

import psutil

from .config import (
    ALERT_DEDUP_WINDOW_S,
    ARP_POLL_INTERVAL_S,
    BANDWIDTH_ALERT_COOLDOWN_S,
    BANDWIDTH_HISTORY_LEN,
    BANDWIDTH_SPIKE_MIN_KBPS,
    BANDWIDTH_SPIKE_MULTIPLIER,
    BANDWIDTH_WARMUP_SAMPLES,
    BASELINE_GRACE_S,
    BEACON_MAX_CV,
    BEACON_MAX_GAP_S,
    BEACON_MIN_GAP_S,
    BEACON_MIN_SAMPLES,
    CHATTY_COMMON_PROCS,
    HEAL_RATE_PER_TICK,
    HIGH_RISK_PORTS,
    KNOWN_SERVICES,
    MAX_ALERTS_KEPT,
    MAX_FEED_ITEMS,
    NETINFO_POLL_INTERVAL_S,
    NOTABLE_PORTS,
    OVERLAY_COOLDOWN_S,
    RISKY_PATH_FRAGMENTS,
    SCAN_DISTINCT_PORTS_THRESHOLD,
    SCAN_INBOUND_DISTINCT_PORTS_THRESHOLD,
    SCAN_WINDOW_S,
    TOR_PORTS,
    TOR_PROCESSES,
    WINDOW_POLL_INTERVAL_S,
)
from .lockdown import get_lockdown_status
from .models import (
    Alert,
    ConnectionRecord,
    FeedItem,
    LanDevice,
    MonitorSnapshot,
    NetworkContext,
    Severity,
    ThreatLevel,
)
from .netinfo import (
    ReverseDnsCache,
    classify_ip,
    fetch_arp_neighbors,
    fetch_network_context,
    is_admin,
    ping_subnet_sweep,
)
from .messages import StatusMessages
from .state import EventLogger, StateStore
from .vendors import is_randomized_mac, lookup_vendor, normalize_mac
from .window_watch import classify_window_title, get_active_window_info


# ---------------------------------------------------------------------------
# Pure, unit-testable threat detection helpers
# ---------------------------------------------------------------------------


def is_risky_executable_path(exe_path: str) -> bool:
    low = (exe_path or "").lower().replace("/", "\\")
    if not low:
        return False
    return any(frag in low for frag in RISKY_PATH_FRAGMENTS)


def detect_arp_anomalies(
    ip_mac_pairs: list[tuple[str, str]],
    gateway_ip: str,
    baseline_gateway_mac: str | None,
) -> list[dict[str, str]]:
    """Detect gateway MAC changes (ARP spoofing) and duplicate MACs across IPs."""
    findings: list[dict[str, str]] = []
    mac_to_ips: dict[str, list[str]] = {}
    gw_mac_now = ""

    for ip, mac in ip_mac_pairs:
        norm = normalize_mac(mac)
        mac_to_ips.setdefault(norm, []).append(ip)
        if gateway_ip and ip == gateway_ip:
            gw_mac_now = norm

    if gateway_ip and baseline_gateway_mac and gw_mac_now:
        base_norm = normalize_mac(baseline_gateway_mac)
        if gw_mac_now != base_norm:
            findings.append(
                {
                    "kind": "arp_spoof",
                    "severity": Severity.CRITICAL.value,
                    "ip": gateway_ip,
                    "mac": gw_mac_now,
                    "old_mac": base_norm,
                }
            )

    for mac, ips in mac_to_ips.items():
        unique_ips = sorted(set(ips))
        if len(unique_ips) >= 2:
            findings.append(
                {
                    "kind": "duplicate_mac",
                    "severity": Severity.HIGH.value,
                    "ip": ", ".join(unique_ips),
                    "mac": mac,
                }
            )

    return findings


def detect_dns_change(current_dns: list[str], baseline_dns: list[str]) -> bool:
    """Return True when the active DNS server set changes from a known baseline."""
    if not current_dns or not baseline_dns:
        return False
    return sorted(set(current_dns)) != sorted(set(baseline_dns))


class ScanBurstTracker:
    """Sliding-window tracker for rapid multi-port connection bursts."""

    def __init__(
        self,
        window_s: float = SCAN_WINDOW_S,
        outbound_threshold: int = SCAN_DISTINCT_PORTS_THRESHOLD,
        inbound_threshold: int = SCAN_INBOUND_DISTINCT_PORTS_THRESHOLD,
    ) -> None:
        self.window_s = window_s
        self.outbound_threshold = outbound_threshold
        self.inbound_threshold = inbound_threshold
        self._events: dict[str, deque[tuple[float, int]]] = {}

    def record(self, key: str, port: int, now: float, inbound: bool = False) -> int | None:
        """Record a port hit and return distinct-port count if threshold is breached."""
        if port <= 0:
            return None
        dq = self._events.setdefault(key, deque())
        cutoff = now - self.window_s
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        dq.append((now, port))
        if len(self._events) > 256:
            self._events = {
                k: v for k, v in self._events.items()
                if v and (now - v[-1][0]) <= self.window_s * 3.0
            }
        distinct = len({p for _, p in dq})
        limit = self.inbound_threshold if inbound else self.outbound_threshold
        if distinct >= limit:
            return distinct
        return None


class BeaconTracker:
    """Detects suspiciously regular heartbeat intervals from non-chatty processes."""

    def __init__(
        self,
        min_samples: int = BEACON_MIN_SAMPLES,
        min_gap_s: float = BEACON_MIN_GAP_S,
        max_gap_s: float = BEACON_MAX_GAP_S,
        max_cv: float = BEACON_MAX_CV,
    ) -> None:
        self.min_samples = min_samples
        self.min_gap_s = min_gap_s
        self.max_gap_s = max_gap_s
        self.max_cv = max_cv
        self._timestamps: dict[str, deque[float]] = {}

    def record_connection(self, key: str, now: float) -> float | None:
        """Record a newly opened connection; return mean interval (s) if robotic."""
        dq = self._timestamps.setdefault(key, deque(maxlen=self.min_samples + 4))
        if dq and (now - dq[-1]) < 1.0:
            return None
        dq.append(now)
        if len(self._timestamps) > 256:
            cutoff_b = now - self.max_gap_s * 3.0
            self._timestamps = {
                k: v for k, v in self._timestamps.items()
                if v and v[-1] >= cutoff_b
            }
        if len(dq) < self.min_samples:
            return None
        gaps = [dq[i] - dq[i - 1] for i in range(1, len(dq))]
        mean_gap = statistics.fmean(gaps)
        if mean_gap < self.min_gap_s or mean_gap > self.max_gap_s:
            return None
        if len(gaps) < 2:
            return None
        stdev = statistics.pstdev(gaps)
        cv = stdev / mean_gap if mean_gap > 0 else 1.0
        if cv <= self.max_cv:
            return mean_gap
        return None


class BandwidthTracker:
    """Tracks live upload/download KB/s and detects sudden traffic spikes."""

    def __init__(self, history_len: int = BANDWIDTH_HISTORY_LEN) -> None:
        self.history_len = history_len
        self.upload_history: deque[float] = deque([0.0] * history_len, maxlen=history_len)
        self.download_history: deque[float] = deque([0.0] * history_len, maxlen=history_len)
        self._baseline_totals: deque[float] = deque(maxlen=40)
        self._last_sent: int | None = None
        self._last_recv: int | None = None
        self._last_ts: float | None = None
        self._last_alert_ts: float | None = None

    def update(self, bytes_sent: int, bytes_recv: int, now: float) -> tuple[float, float, bool]:
        """Feed cumulative byte counters; return (up_kbps, down_kbps, is_spike)."""
        if self._last_ts is None or self._last_sent is None or self._last_recv is None:
            self._last_sent = bytes_sent
            self._last_recv = bytes_recv
            self._last_ts = now
            return 0.0, 0.0, False

        dt = max(now - self._last_ts, 0.05)
        up_delta = max(0, bytes_sent - self._last_sent)
        down_delta = max(0, bytes_recv - self._last_recv)
        self._last_sent = bytes_sent
        self._last_recv = bytes_recv
        self._last_ts = now

        up_kbps = (up_delta / 1024.0) / dt
        down_kbps = (down_delta / 1024.0) / dt
        total_kbps = up_kbps + down_kbps

        self.upload_history.append(up_kbps)
        self.download_history.append(down_kbps)

        is_spike = False
        if len(self._baseline_totals) >= BANDWIDTH_WARMUP_SAMPLES:
            med = max(statistics.median(self._baseline_totals), 128.0)
            cooldown_ok = (
                self._last_alert_ts is None
                or (now - self._last_alert_ts) >= BANDWIDTH_ALERT_COOLDOWN_S
            )
            if (
                total_kbps >= BANDWIDTH_SPIKE_MIN_KBPS
                and total_kbps >= med * BANDWIDTH_SPIKE_MULTIPLIER
                and cooldown_ok
            ):
                is_spike = True
                self._last_alert_ts = now

        # Cap recorded sample slightly so one spike doesn't permanently poison the median
        self._baseline_totals.append(min(total_kbps, BANDWIDTH_SPIKE_MIN_KBPS * 2.0))
        return up_kbps, down_kbps, is_spike


# ---------------------------------------------------------------------------
# Main monitor engine
# ---------------------------------------------------------------------------


class CursorMeMonitor:
    """Thread-safe real-time network monitor, crawler, and threat detector."""

    def __init__(
        self,
        state: StateStore | None = None,
        logger: EventLogger | None = None,
        quips: StatusMessages | None = None,
        on_alert: Callable[[Alert], None] | None = None,
        on_overlay: Callable[[str, str, str], None] | None = None,
        on_whisper: Callable[[str, str], None] | None = None,
        on_pulse: Callable[[str, float], None] | None = None,
        enable_dns: bool = True,
        enable_window_watch: bool = True,
    ) -> None:
        self.state = state or StateStore()
        self.logger = logger or EventLogger()
        self.quips = quips or StatusMessages()
        self.on_alert = on_alert
        self.on_overlay = on_overlay
        self.on_whisper = on_whisper
        self.on_pulse = on_pulse
        self.dns_cache = ReverseDnsCache() if enable_dns else None
        self._enable_window_watch = enable_window_watch

        self._lock = threading.RLock()
        self._start_time = time.time()
        self._elevated = is_admin()
        self._lockdown_active = False
        self._last_lockdown_check_ts = 0.0
        self._last_window_poll_ts = 0.0
        self._last_window_category = ""
        self._last_mood_bubble_ts = 0.0
        self._last_bad_site_ts: dict[str, float] = {}
        self._net_ctx = NetworkContext()
        self._last_netinfo_ts = 0.0
        self._last_arp_ts = 0.0
        self._last_quip_ts = time.time()
        self._last_proc_roast_ts = 0.0
        self._healing = 100.0

        self._proc_cache: dict[int, tuple[str, str, float]] = {}
        self._baseline_listen_ports: set[int] = set()
        self._baseline_lan_macs: set[str] = set()
        self._baseline_established = False
        self._seen_conn_keys: set[str] = set()
        self._alert_dedup: dict[str, float] = {}

        self._scan_tracker = ScanBurstTracker()
        self._beacon_tracker = BeaconTracker()
        self._bw_tracker = BandwidthTracker()
        self._upload_kbps = 0.0
        self._download_kbps = 0.0

        self._connections: list[ConnectionRecord] = []
        self._total_conns = 0
        self._external_conns = 0
        self._external_pids: set[int] = set()
        self._listening_count = 0
        self._cursor_status = "NORMAL (Offline)"
        self._cursor_state_key = "OFFLINE"
        self._lan_devices: dict[str, LanDevice] = {}  # ip -> LanDevice
        self._alerts: list[Alert] = []
        self._feed: deque[FeedItem] = deque(maxlen=MAX_FEED_ITEMS)

        self._crawling = False
        self._last_crawl_time: float | None = None
        self._last_crawl_summary = "No active sweep yet (passive watch ON)"
        self._status_note = ""

        # Startup greeting
        self._add_feed("QUIP", "BOOT", self.quips.get("startup"))

    def close(self) -> None:
        if self.dns_cache:
            self.dns_cache.shutdown()
        self.state.save()

    # -- Helpers -------------------------------------------------------------

    def _add_feed(self, category: str, tag: str, message: str, simulated: bool = False) -> None:
        item = FeedItem(
            timestamp=time.time(),
            category=category,
            tag=tag,
            message=message,
            simulated=simulated,
        )
        with self._lock:
            self._feed.appendleft(item)

    def _resolve_process(self, pid: int) -> tuple[str, str]:
        if pid is None or pid <= 0:
            return ("System", "")
        now = time.time()
        cached = self._proc_cache.get(pid)
        if cached and (now - cached[2]) < 30.0:
            return cached[0], cached[1]
        name = f"PID-{pid}"
        exe = ""
        try:
            proc = psutil.Process(pid)
            name = proc.name() or name
            try:
                exe = proc.exe() or ""
            except (psutil.AccessDenied, OSError):
                exe = ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            pass
        self._proc_cache[pid] = (name, exe, now)
        if len(self._proc_cache) > 512:
            cutoff = now - 60.0
            self._proc_cache = {k: v for k, v in self._proc_cache.items() if v[2] >= cutoff}
        return name, exe

    def _emit_alert(
        self,
        kind: str,
        severity: Severity,
        title: str,
        details: str,
        quip: str,
        entity_key: str,
        simulated: bool = False,
        dedup_window_s: float = ALERT_DEDUP_WINDOW_S,
    ) -> Alert | None:
        now = time.time()
        dedup_key = f"{kind}:{entity_key}"
        with self._lock:
            last_ts = self._alert_dedup.get(dedup_key, 0.0)
            if not simulated and (now - last_ts) < dedup_window_s:
                for existing in self._alerts:
                    if f"{existing.kind}:{existing.entity_key}" == dedup_key and not existing.acknowledged:
                        existing.count += 1
                        existing.timestamp = now
                        return None
                return None

            self._alert_dedup[dedup_key] = now
            if len(self._alert_dedup) > 256:
                cutoff = now - 600.0
                self._alert_dedup = {k: v for k, v in self._alert_dedup.items() if v >= cutoff}
            alert = Alert(
                id=uuid.uuid4().hex[:8],
                timestamp=now,
                kind=kind,
                severity=severity,
                title=title,
                details=details,
                quip=quip,
                entity_key=entity_key,
                simulated=simulated,
            )
            self._alerts.insert(0, alert)
            if len(self._alerts) > MAX_ALERTS_KEPT:
                self._alerts = self._alerts[:MAX_ALERTS_KEPT]

            # Healing factor hit
            damage = {
                Severity.INFO: 0.0,
                Severity.LOW: 4.0,
                Severity.MEDIUM: 12.0,
                Severity.HIGH: 28.0,
                Severity.CRITICAL: 48.0,
            }[severity]
            self._healing = max(5.0, self._healing - damage)

        self._add_feed(severity.value, kind.upper(), f"{title} — {quip}", simulated=simulated)
        self.logger.log_alert(alert)
        if self.on_whisper and severity.rank >= Severity.MEDIUM.rank:
            tail = entity_key.split(":")[-1]
            short_map = {
                "bad_site": ("fake link · close tab", "warn"),
                "tor_detected": (f"tor blocked · {tail}", "tor"),
                "port_scan": (f"port scan · {tail}", "scan"),
                "arp_spoof": ("router id changed", "router"),
                "duplicate_mac": ("dup mac detected", "router"),
                "dns_change": ("dns changed!", "router"),
                "risky_process": (f"temp app · {tail[:10]}", "warn"),
                "suspicious_port": (f"risky port · {tail}", "warn"),
                "inbound_external": (f"inbound · {tail}", "scan"),
                "new_lan_device": (f"new wifi · {title.split()[-1][:12]}", "wifi"),
                "new_listen_port": (f"new port · {tail}", "warn"),
                "bandwidth_spike": ("traffic spike", "scan"),
            }
            msg_txt, glyph = short_map.get(kind, (title[:32].lower(), "warn"))
            if simulated:
                msg_txt = f"sim: {msg_txt}"
            try:
                self.on_whisper(msg_txt, glyph)
            except Exception:
                pass
        if self.on_overlay and severity.rank >= Severity.MEDIUM.rank:
            is_creepy = kind in ("arp_spoof", "port_scan", "tor_detected", "bad_site", "suspicious_port", "risky_process", "inbound_external")
            bubble_title = "! STAY BACK !" if is_creepy else "HEADS UP"
            bubble_text = (
                self.quips.get("creepy_intruder", ip=entity_key.split(":")[-1])
                if kind in ("port_scan", "inbound_external")
                else quip
            )
            try:
                self.on_overlay(bubble_title, bubble_text, "creepy" if is_creepy else "info")
            except Exception:
                pass
        if self.on_alert and severity.rank >= Severity.MEDIUM.rank:
            try:
                self.on_alert(alert)
            except Exception:
                pass
        return alert

    def _compute_threat_level(self) -> ThreatLevel:
        with self._lock:
            active = [a for a in self._alerts if not a.acknowledged]
            if not active:
                return ThreatLevel.CHILL
            max_rank = max(a.severity.rank for a in active)
            if max_rank >= Severity.CRITICAL.rank:
                return ThreatLevel.MAXIMUM_EFFORT
            if max_rank >= Severity.HIGH.rank or len(active) >= 4:
                return ThreatLevel.SPICY
            if max_rank >= Severity.LOW.rank:
                return ThreatLevel.SUS
            return ThreatLevel.CHILL

    # -- Polling steps -------------------------------------------------------

    def _poll_netinfo(self, now: float) -> None:
        ctx = fetch_network_context()
        if not ctx.local_ip:
            return
        with self._lock:
            self._net_ctx = ctx
            self._last_netinfo_ts = now

        baseline_dns = self.state.get_baseline_dns()
        if not baseline_dns and ctx.dns_servers:
            self.state.set_baseline_dns(ctx.dns_servers)
        elif detect_dns_change(ctx.dns_servers, baseline_dns):
            # Auto-trust known cursor.me DNS shield presets (prevents false alarm after user toggles DNS!)
            from .powers import get_current_dns_preset
            live_preset = get_current_dns_preset(ctx.dns_servers)
            if live_preset in ("adguard_ads", "adguard_family", "cloudflare", "cloudflare_family", "quad9"):
                self.state.set_baseline_dns(ctx.dns_servers)
            else:
                dns_str = ", ".join(ctx.dns_servers)
                self._emit_alert(
                    kind="dns_change",
                    severity=Severity.HIGH,
                    title=f"DNS changed to {dns_str}",
                    details=f"Was {', '.join(baseline_dns)}, now {dns_str}",
                    quip=self.quips.get("dns_change", dns=dns_str),
                    entity_key=f"dns:{dns_str}",
                )

        # Ensure self device appears cleanly in LAN map
        if ctx.local_ip:
            self_mac = ctx.local_mac or "SELF"
            with self._lock:
                self._lan_devices[ctx.local_ip] = LanDevice(
                    ip=ctx.local_ip,
                    mac=self_mac,
                    vendor=lookup_vendor(self_mac) if ctx.local_mac else "Local Machine",
                    is_randomized_mac=is_randomized_mac(self_mac) if ctx.local_mac else False,
                    hostname="",
                    is_self=True,
                    label="You (This PC)",
                    status="SELF",
                    alive=True,
                    last_seen=now,
                )

    def _poll_arp(self, now: float) -> None:
        with self._lock:
            local_ip = self._net_ctx.local_ip
            gw_ip = self._net_ctx.gateway_ip
            self._last_arp_ts = now

        pairs = fetch_arp_neighbors(local_ip=local_ip)
        if not pairs:
            return

        # Baseline gateway MAC on first sighting
        gw_mac_now = ""
        for ip, mac in pairs:
            if gw_ip and ip == gw_ip:
                gw_mac_now = normalize_mac(mac)
                break

        baseline_gw_mac = self.state.get_gateway_mac(gw_ip) if gw_ip else None
        if gw_ip and gw_mac_now and not baseline_gw_mac:
            self.state.set_gateway_mac(gw_ip, gw_mac_now)
            baseline_gw_mac = gw_mac_now

        anomalies = detect_arp_anomalies(pairs, gw_ip, baseline_gw_mac)
        spoofed_ips: set[str] = set()
        for finding in anomalies:
            kind = finding["kind"]
            sev = Severity(finding["severity"])
            ip = finding["ip"]
            mac = finding["mac"]
            if kind == "arp_spoof":
                spoofed_ips.add(ip)
                self._emit_alert(
                    kind="arp_spoof",
                    severity=sev,
                    title=f"Gateway MAC changed for {ip}!",
                    details=f"Expected {finding.get('old_mac')}, saw {mac}",
                    quip=self.quips.get("arp_spoof", ip=ip, mac=mac),
                    entity_key=f"arp:{ip}:{mac}",
                    dedup_window_s=60.0,
                )
            elif kind == "duplicate_mac":
                for dup_ip in ip.split(", "):
                    spoofed_ips.add(dup_ip.strip())
                self._emit_alert(
                    kind="duplicate_mac",
                    severity=sev,
                    title=f"Duplicate MAC {mac}",
                    details=f"Claimed by multiple IPs: {ip}",
                    quip=self.quips.get("duplicate_mac", ip=ip, mac=mac),
                    entity_key=f"dupmac:{mac}",
                    dedup_window_s=120.0,
                )

        # Update LAN device map
        first_arp_pass = not self._baseline_lan_macs
        seen_ips_now: set[str] = set()

        for ip, mac in pairs:
            norm = normalize_mac(mac)
            seen_ips_now.add(ip)
            vendor = lookup_vendor(norm)
            rand_mac = is_randomized_mac(norm)
            is_gw = bool(gw_ip and ip == gw_ip)
            trusted_label = self.state.get_device_label(norm)
            host = self.dns_cache.lookup(ip) if self.dns_cache else ""

            if first_arp_pass:
                self._baseline_lan_macs.add(norm)
            self.state.record_mac_seen(norm, vendor, now)

            if ip in spoofed_ips:
                status = "SPOOF_ALERT"
            elif is_gw:
                status = "GATEWAY"
                with self._lock:
                    self._net_ctx.gateway_mac = norm
            elif trusted_label:
                status = "TRUSTED"
            elif norm in self._baseline_lan_macs:
                status = "BASELINE"
            else:
                status = "NEW"

            with self._lock:
                existing = self._lan_devices.get(ip)
                first_seen = existing.first_seen if existing else now
                is_brand_new = existing is None and not first_arp_pass and status == "NEW"
                self._lan_devices[ip] = LanDevice(
                    ip=ip,
                    mac=norm,
                    vendor=vendor,
                    is_randomized_mac=rand_mac,
                    hostname=host or (existing.hostname if existing else ""),
                    is_gateway=is_gw,
                    is_self=False,
                    label=trusted_label or "",
                    status=status,
                    alive=True,
                    first_seen=first_seen,
                    last_seen=now,
                )

            if is_brand_new:
                if rand_mac:
                    self._emit_alert(
                        kind="new_lan_device",
                        severity=Severity.LOW,
                        title=f"Incognito device joined: {ip}",
                        details=f"Randomized/Private MAC {norm}",
                        quip=self.quips.get("randomized_mac", ip=ip, mac=norm, vendor=vendor),
                        entity_key=f"lan:{norm}",
                        dedup_window_s=300.0,
                    )
                else:
                    self._emit_alert(
                        kind="new_lan_device",
                        severity=Severity.MEDIUM,
                        title=f"New LAN device: {ip} ({vendor})",
                        details=f"MAC {norm} appeared on local subnet",
                        quip=self.quips.get("new_lan_device", ip=ip, mac=norm, vendor=vendor),
                        entity_key=f"lan:{norm}",
                        dedup_window_s=300.0,
                    )

        # Mark previously seen non-self devices missing from current ARP cache as stale (keep visible)
        with self._lock:
            for ip, dev in self._lan_devices.items():
                if not dev.is_self and ip not in seen_ips_now and (now - dev.last_seen) > 120.0:
                    dev.alive = False

    def _poll_bandwidth(self, now: float) -> None:
        try:
            io = psutil.net_io_counters()
        except Exception:
            return
        if io is None:
            return
        up_kbps, down_kbps, spiked = self._bw_tracker.update(io.bytes_sent, io.bytes_recv, now)
        with self._lock:
            self._upload_kbps = up_kbps
            self._download_kbps = down_kbps
        if spiked:
            total_mbps = (up_kbps + down_kbps) / 1024.0
            # Bandwidth spikes are usually normal downloads/streams — log quietly
            # and trigger ONE quick subtle cursor glow pulse (no popup/alert noise!).
            self._add_feed("INFO", "BW", f"Bandwidth burst ({total_mbps:.1f} MB/s) — normal download/stream")
            if self.on_pulse is not None:
                try:
                    self.on_pulse("scan", 1.8)
                except Exception:
                    pass

    def _poll_connections(self, now: float) -> None:
        try:
            raw_conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            with self._lock:
                self._status_note = "Partial visibility (try Admin for all PIDs)"
            return
        except Exception:
            return

        records: list[ConnectionRecord] = []
        current_listen_ports: set[int] = set()
        new_keys: set[str] = set()
        external_count = 0
        external_pids: set[int] = set()
        listen_count = 0
        chatty_seen: list[str] = []

        for c in raw_conns:
            laddr = c.laddr
            raddr = c.raddr
            local_ip = laddr.ip if laddr else ""
            local_port = laddr.port if laddr else 0
            remote_ip = raddr.ip if raddr else ""
            remote_port = raddr.port if raddr else 0
            proto = "TCP" if c.type == 1 else "UDP"
            status = getattr(c, "status", "") or ("OPEN" if proto == "UDP" else "")
            pid = c.pid or 0

            proc_name, exe_path = self._resolve_process(pid)
            proc_low = proc_name.lower()
            is_ext, ip_cat = classify_ip(remote_ip)
            risky_path = is_risky_executable_path(exe_path)
            trusted = self.state.is_process_trusted(proc_low) or self.state.is_port_trusted(local_port)

            if status == "LISTEN" or (proto == "UDP" and not remote_ip):
                direction = "LISTEN"
                listen_count += 1
                current_listen_ports.add(local_port)
            elif not is_ext and ip_cat in ("loopback", "lan", "link-local"):
                if local_port in self._baseline_listen_ports and remote_port > 1024 and ip_cat == "lan":
                    direction = "INBOUND"
                else:
                    direction = "LOCAL"
            elif is_ext:
                external_count += 1
                if pid:
                    external_pids.add(pid)
                if local_port in self._baseline_listen_ports and remote_port > 1024:
                    direction = "INBOUND"
                else:
                    direction = "OUTBOUND"
            else:
                direction = "LOCAL"

            svc_port = remote_port if direction == "OUTBOUND" else local_port
            service_label = KNOWN_SERVICES.get(svc_port, "")
            remote_host = self.dns_cache.lookup(remote_ip) if (self.dns_cache and is_ext) else ""

            flag = ""
            risk_score = 0
            if risky_path and is_ext:
                flag = "TEMP-EXE"
                risk_score += 65
            if remote_port in HIGH_RISK_PORTS and is_ext:
                flag = f"PORT-{remote_port}"
                risk_score += 75
            elif remote_port in TOR_PORTS or local_port in TOR_PORTS or proc_low in TOR_PROCESSES:
                flag = "TOR!"
                risk_score += 85
            elif direction == "LISTEN" and local_port in HIGH_RISK_PORTS:
                flag = f"OPEN-{local_port}"
                risk_score += 80
            elif direction == "INBOUND" and is_ext and not trusted:
                flag = "INBOUND"
                risk_score += 50
            elif direction == "LISTEN" and self._baseline_established and local_port not in self._baseline_listen_ports:
                if not trusted:
                    flag = "NEW-PORT"
                    risk_score += 45
            elif is_ext:
                risk_score += 10
            if trusted:
                risk_score = max(0, risk_score - 50)
                if flag in ("NEW-PORT", "INBOUND"):
                    flag = "TRUSTED"

            rec = ConnectionRecord(
                pid=pid,
                process_name=proc_name,
                exe_path=exe_path,
                proto=proto,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                status=status,
                direction=direction,
                remote_host=remote_host,
                service_label=service_label,
                is_external=is_ext,
                is_risky_path=risky_path,
                flag=flag,
                risk_score=risk_score,
                trusted=trusted,
                first_seen=now,
                last_seen=now,
            )
            records.append(rec)
            key = rec.key
            new_keys.add(key)

            if proc_low in CHATTY_COMMON_PROCS and is_ext:
                chatty_seen.append(proc_low)

            # Skip alert generation during initial baseline snapshot
            if not self._baseline_established:
                continue

            is_new_conn = key not in self._seen_conn_keys

            # 0. Tor process or Tor port detection (always flagged loudly!)
            if is_new_conn and (proc_low in TOR_PROCESSES or remote_port in TOR_PORTS or local_port in TOR_PORTS):
                tor_port = remote_port if remote_port in TOR_PORTS else (local_port if local_port in TOR_PORTS else 9050)
                tor_desc = TOR_PORTS.get(tor_port, "Tor Process")
                self._emit_alert(
                    kind="tor_detected",
                    severity=Severity.CRITICAL,
                    title=f"Tor activity blocked/detected: {proc_name} ({tor_desc})",
                    details=f"Port {tor_port} [{proto}] — {remote_ip or local_ip}",
                    quip=self.quips.get("creepy_tor", proc=proc_name, port=tor_port),
                    entity_key=f"tor:{proc_low}:{tor_port}",
                    dedup_window_s=120.0,
                )

            # 1. Suspicious high-risk external port
            if is_new_conn and is_ext and remote_port in HIGH_RISK_PORTS and not trusted:
                desc = HIGH_RISK_PORTS[remote_port]
                self._emit_alert(
                    kind="suspicious_port",
                    severity=Severity.HIGH,
                    title=f"{proc_name} hit port {remote_port} ({desc})",
                    details=f"{remote_ip}:{remote_port} [{proto}]",
                    quip=self.quips.get(
                        "suspicious_port", proc=proc_name, port=remote_port, ip=remote_ip, service=desc
                    ),
                    entity_key=f"sport:{proc_low}:{remote_ip}:{remote_port}",
                )

            # 2. Outbound connection from risky folder (Temp / Downloads / Public)
            if is_new_conn and is_ext and risky_path and not trusted:
                self._emit_alert(
                    kind="risky_process",
                    severity=Severity.HIGH,
                    title=f"Risky-folder app {proc_name} went online",
                    details=f"{exe_path} -> {remote_ip}:{remote_port}",
                    quip=self.quips.get(
                        "risky_process",
                        proc=proc_name,
                        host=exe_path.rsplit("\\", 1)[0] if "\\" in exe_path else exe_path,
                        ip=remote_ip,
                        port=remote_port,
                    ),
                    entity_key=f"rproc:{proc_low}:{exe_path.lower()}",
                    dedup_window_s=180.0,
                )

            # 3. External inbound hitting a local listener
            if is_new_conn and direction == "INBOUND" and is_ext and not trusted:
                self._emit_alert(
                    kind="inbound_external",
                    severity=Severity.MEDIUM,
                    title=f"External inbound {remote_ip} -> :{local_port}",
                    details=f"Target process: {proc_name} [{proto}]",
                    quip=self.quips.get(
                        "inbound_external", ip=remote_ip, port=local_port, proc=proc_name
                    ),
                    entity_key=f"inb:{remote_ip}:{local_port}",
                )

            # 4. Scan burst tracking (outbound distinct ports or inbound multi-port hits)
            if is_new_conn and remote_ip:
                if direction == "INBOUND":
                    hit_count = self._scan_tracker.record(f"in:{remote_ip}", local_port, now, inbound=True)
                    if hit_count:
                        self._emit_alert(
                            kind="port_scan",
                            severity=Severity.CRITICAL,
                            title=f"Possible inbound port scan from {remote_ip}",
                            details=f"{hit_count} distinct local ports hit in {int(SCAN_WINDOW_S)}s",
                            quip=self.quips.get("port_scan", ip=remote_ip, count=hit_count),
                            entity_key=f"scan:in:{remote_ip}",
                            dedup_window_s=90.0,
                        )
                elif is_ext and status == "SYN_SENT":
                    hit_count = self._scan_tracker.record(f"out:{proc_low}:{remote_ip}", remote_port, now, inbound=False)
                    if hit_count:
                        self._emit_alert(
                            kind="port_scan",
                            severity=Severity.HIGH,
                            title=f"Rapid port sweep by {proc_name}",
                            details=f"{hit_count} distinct ports probed on {remote_ip}",
                            quip=self.quips.get("port_scan", ip=proc_name, count=hit_count),
                            entity_key=f"scan:out:{proc_low}:{remote_ip}",
                            dedup_window_s=90.0,
                        )

            # 5. Robotic beacon heuristic for unfamiliar non-chatty apps
            if is_new_conn and is_ext and not trusted and proc_low not in CHATTY_COMMON_PROCS and remote_port > 0:
                mean_gap = self._beacon_tracker.record_connection(
                    f"{proc_low}:{remote_ip}:{remote_port}", now
                )
                if mean_gap is not None:
                    self._emit_alert(
                        kind="beacon",
                        severity=Severity.MEDIUM,
                        title=f"Regular beacon? {proc_name} -> {remote_ip}:{remote_port}",
                        details=f"Heartbeat every ~{mean_gap:.1f}s (very steady interval)",
                        quip=self.quips.get("beacon", proc=proc_name, ip=remote_ip, port=remote_port),
                        entity_key=f"beacon:{proc_low}:{remote_ip}:{remote_port}",
                        dedup_window_s=240.0,
                    )

        # 6. Newly opened listening ports
        if self._baseline_established:
            newly_opened = current_listen_ports - self._baseline_listen_ports
            for port in sorted(newly_opened):
                if port >= 49152 or self.state.is_port_trusted(port):
                    continue
                owner = next((r.process_name for r in records if r.direction == "LISTEN" and r.local_port == port), "Unknown")
                if port in HIGH_RISK_PORTS:
                    sev = Severity.CRITICAL
                    svc = HIGH_RISK_PORTS[port]
                elif port in NOTABLE_PORTS:
                    sev = Severity.MEDIUM
                    svc = NOTABLE_PORTS[port]
                else:
                    sev = Severity.LOW
                    svc = KNOWN_SERVICES.get(port, "Custom Service")
                self._emit_alert(
                    kind="new_listen_port",
                    severity=sev,
                    title=f"New listening port :{port} ({owner})",
                    details=f"Service hint: {svc}",
                    quip=self.quips.get("new_listen_port", proc=owner, port=port, service=svc),
                    entity_key=f"listen:{port}",
                    dedup_window_s=300.0,
                )
                self._baseline_listen_ports.add(port)
        elif (now - self._start_time) >= BASELINE_GRACE_S or not self._baseline_listen_ports:
            self._baseline_listen_ports.update(current_listen_ports)
            if (now - self._start_time) >= BASELINE_GRACE_S:
                self._baseline_established = True
                self._add_feed(
                    "ACTION",
                    "BASELINE",
                    f"Baseline locked: {len(self._baseline_listen_ports)} listening ports memorized. Game on, bub.",
                )

        # Sort most interesting/risky first, then external established, then others
        records.sort(
            key=lambda r: (
                -r.risk_score,
                0 if r.is_external else 1,
                0 if r.status == "ESTABLISHED" else 1,
                r.process_name.lower(),
            )
        )

        with self._lock:
            self._connections = records
            self._total_conns = len(records)
            self._external_conns = external_count
            self._external_pids = external_pids
            self._listening_count = listen_count
            self._seen_conn_keys = new_keys

        # Keep feed strictly operational — zero joke/roast spam
        del chatty_seen

    def _poll_active_window(self, now: float) -> None:
        if not self._enable_window_watch or not self.state.window_watch_enabled:
            return
        self._last_window_poll_ts = now
        title, proc_name = get_active_window_info()
        sig = classify_window_title(title, proc_name)
        if sig is None:
            return

        if sig.kind == "tor":
            last_t = self._last_bad_site_ts.get("tor", 0.0)
            if (now - last_t) >= 45.0:
                self._last_bad_site_ts["tor"] = now
                self._emit_alert(
                    kind="tor_detected",
                    severity=Severity.CRITICAL,
                    title="Tor Browser window detected!",
                    details=sig.title,
                    quip=self.quips.get("creepy_tor", proc="Tor Browser", port=9150),
                    entity_key="tor:browser",
                    dedup_window_s=90.0,
                )
            return

        if sig.kind == "bad_site":
            last_b = self._last_bad_site_ts.get(sig.label, 0.0)
            if (now - last_b) >= 45.0:
                self._last_bad_site_ts[sig.label] = now
                self._emit_alert(
                    kind="bad_site",
                    severity=Severity.HIGH,
                    title=f"Possible fake/bad site ({sig.label})",
                    details=sig.title,
                    quip=self.quips.get("creepy_bad_site", site=sig.label),
                    entity_key=f"badsite:{sig.label}",
                    dedup_window_s=90.0,
                )
            return

        # Good-mood browsing thought bubble (gentle cooldown when switching apps/sites)
        if sig.category != self._last_window_category and (now - self._last_mood_bubble_ts) >= OVERLAY_COOLDOWN_S:
            self._last_window_category = sig.category
            self._last_mood_bubble_ts = now
            line = self.quips.get(sig.category)
            self._add_feed("QUIP", sig.label.upper()[:8], line)
            if self.on_overlay:
                try:
                    self.on_overlay("cursor.me", line, "good")
                except Exception:
                    pass

    def set_lockdown_active(self, active: bool) -> None:
        with self._lock:
            self._lockdown_active = bool(active)
            self._last_lockdown_check_ts = time.time()

    def set_cursor_status(self, state_key: str, label: str) -> None:
        with self._lock:
            self._cursor_state_key = state_key
            self._cursor_status = label

    def sync_dns_baseline(self, dns_servers: list[str] | None = None) -> None:
        """Accept a user-initiated DNS change as the new baseline and clear stale DNS alerts."""
        ctx = fetch_network_context()
        new_dns = list(dns_servers) if dns_servers is not None else list(ctx.dns_servers)
        if new_dns:
            self.state.set_baseline_dns(new_dns)
        with self._lock:
            if ctx.local_ip:
                self._net_ctx = ctx
            self._last_netinfo_ts = time.time()
            for a in self._alerts:
                if a.kind == "dns_change" and not a.acknowledged:
                    a.acknowledged = True
            if not any(not a.acknowledged and a.severity.rank >= Severity.MEDIUM.rank for a in self._alerts):
                self._healing = 100.0

    def push_overlay_note(self, title: str, message: str, mood: str = "info") -> None:
        tag = "LOCKDOWN" if mood == "creepy" else "NOTE"
        self._add_feed("ACTION", tag, message)
        if self.on_overlay:
            try:
                self.on_overlay(title, message, mood)
            except Exception:
                pass

    def poll_once(self) -> MonitorSnapshot:
        """Execute one full monitoring tick and return the updated snapshot."""
        now = time.time()

        if (now - self._last_netinfo_ts) >= NETINFO_POLL_INTERVAL_S or not self._net_ctx.local_ip:
            self._poll_netinfo(now)
        if (now - self._last_arp_ts) >= ARP_POLL_INTERVAL_S:
            self._poll_arp(now)
        if (now - self._last_lockdown_check_ts) >= 30.0:
            self._last_lockdown_check_ts = now
            try:
                with self._lock:
                    self._lockdown_active = get_lockdown_status()
            except Exception:
                pass

        self._poll_bandwidth(now)
        self._poll_connections(now)
        if (now - self._last_window_poll_ts) >= WINDOW_POLL_INTERVAL_S:
            self._poll_active_window(now)

        # Healing factor regenerates gently when no critical/high unack'd alerts exist
        with self._lock:
            active_bad = sum(
                1 for a in self._alerts if not a.acknowledged and a.severity.rank >= Severity.MEDIUM.rank
            )
            if active_bad == 0:
                self._healing = min(100.0, self._healing + HEAL_RATE_PER_TICK)
            elif active_bad == 1:
                self._healing = min(100.0, self._healing + 0.3)

        return self.get_snapshot()

    # -- Interactive actions -------------------------------------------------

    def trigger_lan_crawl(self) -> bool:
        """Start an active polite /24 LAN sweep in a background thread."""
        with self._lock:
            if self._crawling:
                return False
            prefix = self._net_ctx.subnet_prefix
            self_ip = self._net_ctx.local_ip
            if not prefix:
                self._add_feed("INFO", "CRAWL", "No active private subnet detected yet — try again in a sec, bub.")
                return False
            self._crawling = True

        self._add_feed("ACTION", "CRAWL", self.quips.get("crawl_start", host=f"{prefix}.0/24"))

        def _worker() -> None:
            try:
                alive = ping_subnet_sweep(prefix, self_ip=self_ip)
                now = time.time()
                self._poll_arp(now)
                with self._lock:
                    count = max(len([d for d in self._lan_devices.values() if d.alive]), len(alive))
                    self._last_crawl_time = now
                    self._last_crawl_summary = f"Found {count} live devices on {prefix}.0/24"
                self._add_feed("ACTION", "CRAWL", self.quips.get("crawl_done", count=count))
            finally:
                with self._lock:
                    self._crawling = False

        threading.Thread(target=_worker, daemon=True, name="cursor-me-crawl").start()
        return True

    def heal_all_alerts(self) -> int:
        """Acknowledge all active alerts and boost the healing factor."""
        with self._lock:
            count = 0
            for a in self._alerts:
                if not a.acknowledged:
                    a.acknowledged = True
                    count += 1
            self._healing = 100.0
        msg = self.quips.get("heal", count=count) if count else self.quips.get("all_clear")
        self._add_feed("ACTION", "HEAL", msg)
        self.logger.log_event("heal", {"cleared_count": count})
        return count

    def trust_latest_new_device(self) -> str:
        """Trust the newest untrusted NEW LAN device so cursor.me stops barking at it."""
        target: LanDevice | None = None
        with self._lock:
            news = [d for d in self._lan_devices.values() if d.status == "NEW" and not d.is_self]
            if news:
                news.sort(key=lambda d: d.last_seen, reverse=True)
                target = news[0]
        if target is None:
            self._add_feed("INFO", "TRUST", "No mystery NEW Wi-Fi devices waiting to be adopted right now, bub.")
            return ""
        self.state.trust_device(target.mac, target.vendor if target.vendor != "Unknown Vendor" else f"Trusted {target.ip}")
        with self._lock:
            target.status = "TRUSTED"
            target.label = self.state.get_device_label(target.mac) or "Trusted"
            for a in self._alerts:
                if a.entity_key == f"lan:{target.mac}":
                    a.acknowledged = True
        msg = self.quips.get("trust_device", ip=target.ip, mac=target.mac)
        self._add_feed("ACTION", "TRUST", msg)
        self.logger.log_event("trust_device", {"ip": target.ip, "mac": target.mac})
        return msg

    def toggle_mute(self) -> bool:
        new_val = not self.state.muted
        self.state.set_muted(new_val)
        self._add_feed("ACTION", "MUTE", self.quips.get("mute_on" if new_val else "mute_off"))
        return new_val

    def drop_joke(self) -> str:
        msg = self.quips.get("all_clear")
        self._add_feed("INFO", "STATUS", msg)
        return msg

    def inject_demo_event(self, step: int) -> Alert | None:
        """Inject a clearly labeled SIMULATED threat event for safe `--demo` previewing."""
        gw = self._net_ctx.gateway_ip or "192.168.1.1"
        scenarios = [
            (
                "new_lan_device",
                Severity.MEDIUM,
                "[SIM] New LAN device: 192.168.1.213 (Private/Randomized MAC)",
                "Simulated neighbor joining Wi-Fi with incognito MAC A2:4F:11:9B:3C:07",
                self.quips.get("randomized_mac", ip="192.168.1.213", mac="A2:4F:11:9B:3C:07"),
                "sim:lan",
            ),
            (
                "suspicious_port",
                Severity.HIGH,
                "[SIM] totally_legit.exe hit port 4444 (Metasploit/Reverse shell classic)",
                "Simulated outbound connection to 203.0.113.66:4444",
                self.quips.get(
                    "suspicious_port",
                    proc="totally_legit.exe",
                    port=4444,
                    ip="203.0.113.66",
                    service="Metasploit/Reverse shell classic",
                ),
                "sim:port4444",
            ),
            (
                "port_scan",
                Severity.HIGH,
                "[SIM] Possible inbound port scan from 198.51.100.42",
                "Simulated sweep hitting 14 distinct ports in 6s",
                self.quips.get("port_scan", ip="198.51.100.42", count=14),
                "sim:scan",
            ),
            (
                "arp_spoof",
                Severity.CRITICAL,
                f"[SIM] Gateway MAC changed for {gw}!",
                "Expected E0:E2:58:11:22:33, saw DE:AD:BE:EF:CA:FE",
                self.quips.get("arp_spoof", ip=gw, mac="DE:AD:BE:EF:CA:FE"),
                "sim:arp",
            ),
        ]
        kind, sev, title, details, quip, entity = scenarios[step % len(scenarios)]
        return self._emit_alert(
            kind=kind,
            severity=sev,
            title=title,
            details=details,
            quip=quip,
            entity_key=entity,
            simulated=True,
        )

    def inject_simulated_attack_link(self) -> Alert | None:
        """Emit a harmless [SIM] phishing-link alert (RFC 2606 .example domain, zero traffic)."""
        return self._emit_alert(
            kind="bad_site",
            severity=Severity.HIGH,
            title="[SIM] fake attack link: https://paypa1-secure-login.example/verify",
            details="Simulated phishing link test (no network request made). Click clear alerts to reset.",
            quip="simulation drill — paypa1.example flagged as phishing.",
            entity_key=f"sim:phish:{int(time.time() * 10) % 100000}",
            simulated=True,
        )

    def inject_random_sim_drill(self) -> tuple[Alert | None, str, str, float]:
        """Emit one randomized [SIM] drill with varying intensity.

        Returns (alert, whisper_text, severity_key, pulse_seconds).
        Strictly local/harmless — zero real traffic or system changes.
        """
        import random

        tag = int(time.time() * 10) % 100000
        # Weighted across intensities: low / medium / high / critical
        pool = [
            # LOW
            (
                "http_link", Severity.LOW, "low", 3.2,
                "http only · promo.example",
                "[SIM·LOW] plain http link: http://free-gifts.example/claim",
                "Simulated unencrypted HTTP link check.",
                "low drill — unencrypted http link flagged.",
                f"sim:low:http:{tag}",
            ),
            (
                "new_lan_device", Severity.LOW, "low", 3.4,
                "new wifi · 192.168.1.213",
                "[SIM·LOW] new neighbor on wi-fi: 192.168.1.213",
                "Simulated unknown phone joining with randomized MAC.",
                "low drill — incognito MAC wandered onto your wi-fi.",
                f"sim:low:wifi:{tag}",
            ),
            # MEDIUM
            (
                "suspicious_port", Severity.MEDIUM, "medium", 5.0,
                "port 6667 · check app",
                "[SIM·MED] unknown_tool.exe hit IRC port 6667",
                "Simulated outbound connection to 198.51.100.18:6667.",
                "medium drill — retro chat port activity detected.",
                f"sim:med:port:{tag}",
            ),
            (
                "download_risk", Severity.MEDIUM, "medium", 5.2,
                "double ext · invoice.pdf",
                "[SIM·MED] disguised download: invoice.pdf.exe",
                "Simulated double-extension executable landing in Downloads.",
                "medium drill — sneaky .pdf.exe tried to blend in.",
                f"sim:med:dl:{tag}",
            ),
            # HIGH
            (
                "bad_site", Severity.HIGH, "high", 7.2,
                "paypa1.example · fake!",
                "[SIM·HIGH] fake attack link: https://paypa1-secure-login.example/verify",
                "Simulated phishing domain lookalike (no network request).",
                "high drill — paypa1.example flagged as phishing.",
                f"sim:high:phish:{tag}",
            ),
            (
                "port_scan", Severity.HIGH, "high", 7.6,
                "port scan · 198.51.x",
                "[SIM·HIGH] inbound port scan from 198.51.100.42",
                "Simulated sweep probing 18 distinct ports in 4s.",
                "high drill — someone rattled 18 doors in 4 seconds.",
                f"sim:high:scan:{tag}",
            ),
            # CRITICAL
            (
                "tor_detected", Severity.CRITICAL, "critical", 9.5,
                "tor blocked · 9050",
                "[SIM·CRIT] tor onion circuit attempt on port 9050",
                "Simulated Tor proxy/hidden-service attempt (RFC 2606 drill).",
                "CRITICAL drill — tor doorbell kicked back outside.",
                f"sim:crit:tor:{tag}",
            ),
            (
                "arp_spoof", Severity.CRITICAL, "critical", 10.0,
                "router id changed!",
                "[SIM·CRIT] possible arp spoof on gateway 192.168.1.1",
                "Simulated gateway MAC mismatch (mitm drill).",
                "CRITICAL drill — router's identity suddenly changed!",
                f"sim:crit:arp:{tag}",
            ),
        ]
        kind, sev, lvl_key, pulse_s, whisper_txt, title, details, quip, entity = random.choice(pool)
        alert = self._emit_alert(
            kind=kind,
            severity=sev,
            title=title,
            details=details,
            quip=quip,
            entity_key=entity,
            simulated=True,
        )
        return alert, whisper_txt, lvl_key, pulse_s

    def get_snapshot(self) -> MonitorSnapshot:
        """Return a thread-safe snapshot of current state for TUI and tray."""
        with self._lock:
            devices = sorted(
                self._lan_devices.values(),
                key=lambda d: (
                    0 if d.status == "SPOOF_ALERT" else 1 if d.status == "NEW" else 2 if d.is_gateway else 3 if d.is_self else 4,
                    tuple(int(p) for p in d.ip.split(".")) if d.ip.count(".") == 3 else (999,),
                ),
            )
            active_count = sum(1 for a in self._alerts if not a.acknowledged)
            return MonitorSnapshot(
                timestamp=time.time(),
                uptime_s=time.time() - self._start_time,
                threat_level=self._compute_threat_level(),
                healing_factor=self._healing,
                net_context=NetworkContext(
                    adapter_name=self._net_ctx.adapter_name,
                    local_ip=self._net_ctx.local_ip,
                    subnet_prefix=self._net_ctx.subnet_prefix,
                    gateway_ip=self._net_ctx.gateway_ip,
                    gateway_mac=self._net_ctx.gateway_mac,
                    dns_servers=list(self._net_ctx.dns_servers),
                    local_mac=self._net_ctx.local_mac,
                ),
                upload_kbps=self._upload_kbps,
                download_kbps=self._download_kbps,
                upload_history=list(self._bw_tracker.upload_history),
                download_history=list(self._bw_tracker.download_history),
                total_connections=self._total_conns,
                external_connections=self._external_conns,
                listening_count=self._listening_count,
                connections=list(self._connections),
                lan_devices=list(devices),
                alerts=list(self._alerts[:40]),
                active_alert_count=active_count,
                feed=list(self._feed),
                muted=self.state.muted,
                crawling=self._crawling,
                last_crawl_time=self._last_crawl_time,
                last_crawl_summary=self._last_crawl_summary,
                elevated_admin=self._elevated,
                lockdown_active=self._lockdown_active,
                status_note=self._status_note,
                cursor_status=self._cursor_status,
                cursor_state_key=self._cursor_state_key,
                external_pids=tuple(self._external_pids),
            )
