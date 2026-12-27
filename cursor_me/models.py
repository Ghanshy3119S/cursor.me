"""Data models shared across cursor.me modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import time


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class ThreatLevel(str, Enum):
    CHILL = "CHILL"
    SUS = "SUS"
    SPICY = "SPICY"
    MAXIMUM_EFFORT = "MAXIMUM EFFORT"


@dataclass
class ConnectionRecord:
    pid: int
    process_name: str
    exe_path: str
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    status: str
    direction: str  # LISTEN | OUTBOUND | INBOUND | LOCAL
    remote_host: str = ""
    service_label: str = ""
    is_external: bool = False
    is_risky_path: bool = False
    flag: str = ""
    risk_score: int = 0
    trusted: bool = False
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    @property
    def key(self) -> str:
        return f"{self.proto}:{self.pid}:{self.local_ip}:{self.local_port}->{self.remote_ip}:{self.remote_port}"

    @property
    def endpoint_label(self) -> str:
        if not self.remote_ip:
            return f"*:{self.local_port}"
        host = self.remote_host or self.remote_ip
        if len(host) > 28:
            host = host[:25] + "..."
        return f"{host}:{self.remote_port}"


@dataclass
class LanDevice:
    ip: str
    mac: str
    vendor: str
    is_randomized_mac: bool = False
    hostname: str = ""
    is_gateway: bool = False
    is_self: bool = False
    label: str = ""
    status: str = "BASELINE"  # SELF | GATEWAY | TRUSTED | BASELINE | NEW | SPOOF_ALERT
    alive: bool = True
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    @property
    def display_name(self) -> str:
        if self.label:
            return self.label
        if self.is_self:
            return "You (This PC)"
        if self.is_gateway:
            return "Router / Gateway"
        if self.hostname:
            return self.hostname
        return self.vendor


@dataclass
class Alert:
    id: str
    timestamp: float
    kind: str
    severity: Severity
    title: str
    details: str
    quip: str
    entity_key: str
    acknowledged: bool = False
    simulated: bool = False
    count: int = 1


@dataclass
class FeedItem:
    timestamp: float
    category: str  # QUIP | INFO | LOW | MEDIUM | HIGH | CRITICAL | ACTION
    tag: str
    message: str
    simulated: bool = False


@dataclass
class NetworkContext:
    adapter_name: str = "Unknown"
    local_ip: str = ""
    subnet_prefix: str = ""
    gateway_ip: str = ""
    gateway_mac: str = ""
    dns_servers: list[str] = field(default_factory=list)
    local_mac: str = ""


@dataclass
class MonitorSnapshot:
    timestamp: float
    uptime_s: float
    threat_level: ThreatLevel
    healing_factor: float
    net_context: NetworkContext
    upload_kbps: float
    download_kbps: float
    upload_history: list[float]
    download_history: list[float]
    total_connections: int
    external_connections: int
    listening_count: int
    connections: list[ConnectionRecord]
    lan_devices: list[LanDevice]
    alerts: list[Alert]
    active_alert_count: int
    feed: list[FeedItem]
    muted: bool
    crawling: bool
    last_crawl_time: float | None
    last_crawl_summary: str
    elevated_admin: bool
    lockdown_active: bool = False
    status_note: str = ""
    cursor_status: str = "NORMAL (Idle)"
    cursor_state_key: str = "OFFLINE"
    external_pids: tuple[int, ...] = ()
