"""Windows-friendly network discovery, ARP parsing, DNS cache, and polite LAN crawler."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from .config import DNS_CACHE_TTL_S
from .models import NetworkContext
from .vendors import is_broadcast_or_multicast_mac, normalize_mac

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_MAC_RE = re.compile(r"\b([0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5})\b")
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def is_admin() -> bool:
    """Return True if running with elevated privileges."""
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def run_hidden_cmd(args: list[str], timeout: float = 6.0) -> str:
    """Run a system command with no flashing console window on Windows."""
    try:
        res = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
        )
        return res.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def classify_ip(ip_str: str) -> tuple[bool, str]:
    """Return (is_external, category_label) for an IP address string."""
    if not ip_str:
        return False, "none"
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, "invalid"
    if addr.is_unspecified:
        return False, "any"
    if addr.is_loopback:
        return False, "loopback"
    if addr.is_multicast:
        return False, "multicast"
    if addr.is_link_local:
        return False, "link-local"
    if addr.is_private:
        return False, "lan"
    if addr.is_reserved:
        return False, "reserved"
    return True, "external"


def parse_ipconfig(output: str) -> NetworkContext:
    """Parse Windows `ipconfig /all` output into the primary active IPv4 NetworkContext."""
    if not output:
        return NetworkContext()

    blocks: list[tuple[str, list[str]]] = []
    current_header = ""
    current_lines: list[str] = []

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if not line:
            continue
        if not line[0].isspace() and line.endswith(":"):
            if current_header:
                blocks.append((current_header, current_lines))
            current_header = line.rstrip(":")
            current_lines = []
        elif current_header:
            current_lines.append(line)
    if current_header:
        blocks.append((current_header, current_lines))

    best_ctx: NetworkContext | None = None

    for header, lines in blocks:
        ipv4 = ""
        gateway = ""
        mac = ""
        dns_servers: list[str] = []
        reading_dns = False

        for line in lines:
            stripped = line.strip()
            low = stripped.lower()

            if reading_dns:
                if ":" in stripped:
                    reading_dns = False
                else:
                    ip_match = _IPV4_RE.search(stripped)
                    if ip_match:
                        cand = ip_match.group(1)
                        if cand != "0.0.0.0" and cand not in dns_servers:
                            dns_servers.append(cand)
                    continue

            if low.startswith("physical address"):
                mac_match = _MAC_RE.search(stripped)
                if mac_match:
                    mac = normalize_mac(mac_match.group(1))
            elif "ipv4 address" in low:
                ip_match = _IPV4_RE.search(stripped)
                if ip_match:
                    ipv4 = ip_match.group(1)
            elif "default gateway" in low:
                ip_match = _IPV4_RE.search(stripped)
                if ip_match:
                    gateway = ip_match.group(1)
            elif low.startswith("dns servers"):
                reading_dns = True
                ip_match = _IPV4_RE.search(stripped)
                if ip_match:
                    cand = ip_match.group(1)
                    if cand != "0.0.0.0" and cand not in dns_servers:
                        dns_servers.append(cand)

        if ipv4 and gateway:
            parts = ipv4.split(".")
            prefix = ".".join(parts[:3]) if len(parts) == 4 else ""
            ctx = NetworkContext(
                adapter_name=header,
                local_ip=ipv4,
                subnet_prefix=prefix,
                gateway_ip=gateway,
                dns_servers=dns_servers,
                local_mac=mac,
            )
            # Prefer Wi-Fi or Ethernet over virtual/tunnel adapters when both have gateways
            h_low = header.lower()
            is_virtual = any(k in h_low for k in ("vethernet", "virtual", "hyper-v", "wsl", "loopback"))
            if best_ctx is None:
                best_ctx = ctx
            elif not is_virtual and any(
                k in best_ctx.adapter_name.lower() for k in ("vethernet", "virtual", "hyper-v", "wsl")
            ):
                best_ctx = ctx

    return best_ctx or NetworkContext()


def parse_arp_table(output: str, interface_ip: str = "") -> list[tuple[str, str]]:
    """Parse `arp -a` output and return unique (ip, normalized_mac) pairs for real LAN hosts."""
    if not output:
        return []

    results: list[tuple[str, str]] = []
    seen_ips: set[str] = set()
    active_section = not bool(interface_ip)

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith("interface:"):
            if interface_ip:
                active_section = interface_ip in line
            else:
                active_section = True
            continue
        if not active_section:
            continue

        ip_match = _IPV4_RE.search(line)
        mac_match = _MAC_RE.search(line)
        if not ip_match or not mac_match:
            continue

        ip = ip_match.group(1)
        mac = normalize_mac(mac_match.group(1))
        if is_broadcast_or_multicast_mac(mac):
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_multicast or addr.is_loopback or addr.is_unspecified:
            continue
        if ip.endswith(".255"):
            continue
        if ip not in seen_ips:
            seen_ips.add(ip)
            results.append((ip, mac))

    return results


def fetch_network_context() -> NetworkContext:
    """Query current active Windows IPv4 network configuration."""
    out = run_hidden_cmd(["ipconfig", "/all"], timeout=5.0)
    ctx = parse_ipconfig(out)
    if not ctx.local_ip:
        # Lightweight socket fallback
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(("8.8.8.8", 80))
                local_ip = sock.getsockname()[0]
                parts = local_ip.split(".")
                ctx.local_ip = local_ip
                ctx.subnet_prefix = ".".join(parts[:3]) if len(parts) == 4 else ""
        except OSError:
            pass
    return ctx


def fetch_arp_neighbors(local_ip: str = "") -> list[tuple[str, str]]:
    """Read current Windows ARP neighbor table."""
    out = run_hidden_cmd(["arp", "-a"], timeout=5.0)
    neighbors = parse_arp_table(out, interface_ip=local_ip)
    if not neighbors and local_ip:
        # Fallback if interface header wording differs
        neighbors = parse_arp_table(out, interface_ip="")
    return neighbors


def _ping_one(ip: str, timeout_ms: int) -> bool:
    out = run_hidden_cmd(["ping", "-n", "1", "-w", str(timeout_ms), "-l", "1", ip], timeout=1.5)
    return "ttl=" in out.lower()


def ping_subnet_sweep(
    subnet_prefix: str,
    self_ip: str = "",
    timeout_ms: int = 250,
    max_workers: int = 32,
) -> list[str]:
    """Politely ping a local private /24 subnet to refresh ARP neighbors."""
    if not subnet_prefix:
        return []
    try:
        test_addr = ipaddress.ip_address(f"{subnet_prefix}.1")
    except ValueError:
        return []
    if not test_addr.is_private:
        # Strictly refuse scanning non-private IP space
        return []

    targets = [f"{subnet_prefix}.{host}" for host in range(1, 255) if f"{subnet_prefix}.{host}" != self_ip]
    alive: list[str] = []

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_ping_one, ip, timeout_ms): ip for ip in targets}
        for fut in as_completed(futures):
            ip = futures[fut]
            try:
                if fut.result():
                    alive.append(ip)
            except Exception:
                pass
    alive.sort(key=lambda s: tuple(int(p) for p in s.split(".")))
    return alive


class ReverseDnsCache:
    """Asynchronous, non-blocking reverse DNS resolver with TTL caching."""

    def __init__(self, ttl_s: float = DNS_CACHE_TTL_S, max_workers: int = 4) -> None:
        self.ttl_s = ttl_s
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[str, float]] = {}
        self._pending: set[str] = set()
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="cursor-me-dns")
        self._closed = False

    def lookup(self, ip: str) -> str:
        """Return cached hostname if known, else queue background lookup and return ''."""
        if not ip or self._closed:
            return ""
        now = time.time()
        with self._lock:
            entry = self._cache.get(ip)
            if entry is not None:
                host, expires_at = entry
                if now < expires_at:
                    return host
            if ip in self._pending:
                return entry[0] if entry else ""
            self._pending.add(ip)

        try:
            self._pool.submit(self._resolve, ip)
        except RuntimeError:
            with self._lock:
                self._pending.discard(ip)
        return ""

    def _resolve(self, ip: str) -> None:
        host = ""
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            # Shorten noisy reverse PTR labels safely
            if host.endswith(".in-addr.arpa") or host == ip:
                host = ""
        except (OSError, socket.herror, socket.gaierror):
            host = ""
        with self._lock:
            self._cache[ip] = (host, time.time() + self.ttl_s)
            self._pending.discard(ip)

    def shutdown(self) -> None:
        self._closed = True
        self._pool.shutdown(wait=False, cancel_futures=True)
