"""Direct reversible Windows Firewall rules + local safe domain sinkhole (`0.0.0.0` / `127.0.0.1`).

Strict defensive guardrails:
- Every rule is tagged with `CURSORME_RULE_` (firewall) or `# >>> CURSORME-DIVERT >>>` (hosts)
  so removal is always 1-click and never touches stock Windows rules.
- Refuses blocking loopback (`127.0.0.1`/`::1`), invalid IPs/ports, protected Windows system
  executables, cursor.me's own Python executable, or allowlisted critical domains.
- Traffic diversion strictly sinkholes locally (`0.0.0.0` or `127.0.0.1`) — never forwards
  traffic to untrusted third-party hosts.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

from .config import DATA_DIR
from .netinfo import is_admin, run_hidden_cmd
from .powers import flush_dns_cache

RULE_PREFIX = "CURSORME_RULE_"
RULES_META_FILE = DATA_DIR / "firewall_rules.json"
_HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
_DIVERT_START = "# >>> CURSORME-DIVERT >>>"
_DIVERT_END = "# <<< CURSORME-DIVERT <<<"

_PROTECTED_EXES = {
    "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "winlogon.exe", "fontdrvhost.exe",
    "spoolsv.exe", "msmpeng.exe", "searchhost.exe", "startmenuexperiencehost.exe",
    "python.exe", "pythonw.exe",
}

_SAFE_DOMAINS = {
    "localhost", "google.com", "microsoft.com", "windows.com", "cloudflare.com",
    "github.com", "apple.com", "openai.com",
}


def _load_meta() -> list[dict]:
    try:
        if RULES_META_FILE.exists():
            data = json.loads(RULES_META_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
    except Exception:
        pass
    return []


def _save_meta(rules: list[dict]) -> None:
    try:
        RULES_META_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = RULES_META_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(rules, indent=2), encoding="utf-8")
        os.replace(tmp, RULES_META_FILE)
    except OSError:
        pass


def _valid_ip_or_cidr(val: str) -> str:
    raw = (val or "").strip()
    if not raw:
        return ""
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            if net.is_loopback or net.prefixlen < 8:
                return ""
            return str(net)
        ip = ipaddress.ip_address(raw)
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            return ""
        return str(ip)
    except ValueError:
        return ""


def _valid_port(val: str) -> str:
    raw = (val or "").strip()
    if re.fullmatch(r"\d{1,5}", raw):
        p = int(raw)
        return str(p) if 1 <= p <= 65535 else ""
    if re.fullmatch(r"\d{1,5}-\d{1,5}", raw):
        a, b = map(int, raw.split("-", 1))
        if 1 <= a <= b <= 65535:
            return f"{a}-{b}"
    return ""


def _valid_domain(val: str) -> str:
    raw = (val or "").strip().lower()
    if "://" in raw:
        try:
            raw = (urlparse(raw).hostname or "").lower()
        except ValueError:
            return ""
    dom = raw.removeprefix("www.").strip(".")
    if not dom or "." not in dom or len(dom) > 120:
        return ""
    if dom.endswith((".local", ".invalid")):
        return ""
    if dom in _SAFE_DOMAINS:
        return ""
    if not re.fullmatch(r"[a-z0-9.-]+", dom):
        return ""
    return dom


def _safe_exe_path(val: str) -> str:
    raw = (val or "").strip().strip('"')
    if not raw:
        return ""
    p = Path(raw)
    name = p.name.lower()
    if name in _PROTECTED_EXES:
        return ""
    if str(p).lower() == str(Path(sys.executable)).lower():
        return ""
    if p.suffix.lower() != ".exe":
        return ""
    return str(p)


def list_all_rules() -> list[dict]:
    """Return all tracked cursor.me firewall rules + local hosts sinkhole rules."""
    rules = list(_load_meta())
    # Sync hosts divert block so UI always reflects disk reality
    diverts = _read_diverts_from_hosts()
    existing_div = {r.get("target") for r in rules if r.get("kind") == "divert"}
    for dom, sink_ip in diverts:
        if dom not in existing_div:
            rules.append({
                "id": f"DIVERT_{hashlib.sha1(dom.encode()).hexdigest()[:8]}",
                "kind": "divert",
                "target": dom,
                "action": f"divert->{sink_ip}",
                "direction": "out",
                "proto": "dns",
                "label": f"sinkhole {dom} -> {sink_ip}",
            })
    return rules


def _read_diverts_from_hosts() -> list[tuple[str, str]]:
    if not _HOSTS_PATH.exists():
        return []
    try:
        txt = _HOSTS_PATH.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    if _DIVERT_START not in txt or _DIVERT_END not in txt:
        return []
    block = txt.split(_DIVERT_START, 1)[1].split(_DIVERT_END, 1)[0]
    out: list[tuple[str, str]] = []
    for line in block.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
            out.append((parts[1].lower(), parts[0]))
    return out


def _write_diverts_to_hosts(entries: list[tuple[str, str]]) -> tuple[bool, str]:
    if os.name != "nt":
        return False, "windows only"
    if not is_admin():
        return False, "need admin perms to edit hosts divert table"
    try:
        txt = _HOSTS_PATH.read_text(encoding="utf-8", errors="ignore") if _HOSTS_PATH.exists() else ""
        if _DIVERT_START in txt and _DIVERT_END in txt:
            pre = txt.split(_DIVERT_START, 1)[0].rstrip()
            post = txt.split(_DIVERT_END, 1)[1].lstrip()
            txt = (pre + ("\n\n" + post if post else "")).strip()
        if entries:
            lines = [_DIVERT_START] + [f"{ip} {dom}" for dom, ip in entries] + [_DIVERT_END]
            block = "\n".join(lines)
            new_txt = (txt + "\n\n" + block + "\n") if txt else (block + "\n")
        else:
            new_txt = (txt + "\n") if txt else ""
        _HOSTS_PATH.write_text(new_txt, encoding="utf-8")
        flush_dns_cache()
        return True, "updated hosts divert table"
    except OSError as exc:
        return False, f"hosts write failed: {exc}"


def add_firewall_rule(
    kind: str,
    target: str,
    direction: str = "both",
    proto: str = "TCP",
    sink_ip: str = "0.0.0.0",
    label: str = "",
) -> tuple[bool, str]:
    """Add a tagged reversible firewall block rule (ip/port/app) or safe local domain divert."""
    k = (kind or "").strip().lower()
    dir_clean = (direction or "both").strip().lower()
    if dir_clean not in ("in", "out", "both"):
        dir_clean = "both"
    proto_clean = "UDP" if (proto or "").upper() == "UDP" else "TCP"

    if k == "divert":
        dom = _valid_domain(target)
        if not dom:
            return False, "invalid or protected domain"
        sip = "127.0.0.1" if sink_ip == "127.0.0.1" else "0.0.0.0"
        cur = [(d, ip) for d, ip in _read_diverts_from_hosts() if d != dom]
        cur.append((dom, sip))
        ok, msg = _write_diverts_to_hosts(cur)
        if ok:
            return True, f"diverted {dom} -> {sip} (local sinkhole)"
        return False, msg

    if os.name != "nt":
        return False, "windows only"
    if not is_admin():
        return False, "need admin perms for firewall rules"

    short_hash = hashlib.sha1(f"{k}:{target}:{dir_clean}:{proto_clean}".encode("utf-8")).hexdigest()[:8].upper()
    rule_id = f"{RULE_PREFIX}{k.upper()}_{short_hash}"

    dirs = ["in", "out"] if dir_clean == "both" else [dir_clean]
    if k == "ip":
        clean_ip = _valid_ip_or_cidr(target)
        if not clean_ip:
            return False, "invalid, loopback, or overly broad ip/cidr"
        for d in dirs:
            rname = f"{rule_id}_{d.upper()}"
            out = run_hidden_cmd(
                ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rname}", f"dir={d}", "action=block", f"remoteip={clean_ip}", "enable=yes"],
                timeout=6.0,
            )
            if "access is denied" in out.lower() or "requires elevation" in out.lower():
                return False, "need admin perms for firewall rules"
        clean_target = clean_ip
        disp = label or f"block ip {clean_ip}"
        proto_lbl = "any"
    elif k == "port":
        clean_port = _valid_port(target)
        if not clean_port:
            return False, "invalid port (use 1-65535 or e.g. 9000-9100)"
        for d in dirs:
            rname = f"{rule_id}_{d.upper()}"
            out = run_hidden_cmd(
                ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rname}", f"dir={d}", "action=block", f"protocol={proto_clean}", f"localport={clean_port}", "enable=yes"],
                timeout=6.0,
            )
            if "access is denied" in out.lower() or "requires elevation" in out.lower():
                return False, "need admin perms for firewall rules"
        clean_target = clean_port
        disp = label or f"block {proto_clean.lower()} :{clean_port}"
        proto_lbl = proto_clean.lower()
    elif k == "app":
        clean_exe = _safe_exe_path(target)
        if not clean_exe:
            return False, "invalid or protected system executable"
        dirs = ["out"] if dir_clean == "both" else dirs
        for d in dirs:
            rname = f"{rule_id}_{d.upper()}"
            out = run_hidden_cmd(
                ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rname}", f"dir={d}", "action=block", f"program={clean_exe}", "enable=yes"],
                timeout=6.0,
            )
            if "access is denied" in out.lower() or "requires elevation" in out.lower():
                return False, "need admin perms for firewall rules"
        clean_target = clean_exe
        disp = label or f"block app {Path(clean_exe).name}"
        proto_lbl = "any"
    else:
        return False, f"unknown rule kind: {kind}"

    rules = [r for r in _load_meta() if r.get("id") != rule_id]
    rules.append({
        "id": rule_id,
        "kind": k,
        "target": clean_target,
        "action": "block",
        "direction": dir_clean,
        "proto": proto_lbl,
        "dirs_created": dirs,
        "label": disp,
    })
    _save_meta(rules)
    return True, disp


def remove_rule(rule_id: str, kind: str = "", target: str = "") -> tuple[bool, str]:
    """Remove a single tagged cursor.me firewall or divert rule."""
    if kind == "divert" or str(rule_id).startswith("DIVERT_"):
        dom = (target or "").strip().lower()
        cur = [(d, ip) for d, ip in _read_diverts_from_hosts() if d != dom]
        return _write_diverts_to_hosts(cur)

    if os.name != "nt":
        return False, "windows only"
    if not is_admin():
        return False, "need admin perms to remove firewall rules"

    rules = _load_meta()
    match = next((r for r in rules if r.get("id") == rule_id), None)
    dirs = match.get("dirs_created", ["in", "out"]) if match else ["in", "out"]
    for d in dirs:
        run_hidden_cmd(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_id}_{str(d).upper()}"],
            timeout=6.0,
        )
    new_rules = [r for r in rules if r.get("id") != rule_id]
    _save_meta(new_rules)
    return True, f"removed {rule_id}"


def clear_all_custom_rules() -> tuple[bool, str]:
    """Cleanly remove every custom CURSORME_RULE_* firewall entry and CURSORME-DIVERT hosts line."""
    if os.name != "nt":
        return False, "windows only"
    if not is_admin():
        return False, "need admin perms to clear firewall rules"
    for r in _load_meta():
        for d in r.get("dirs_created", ["in", "out"]):
            run_hidden_cmd(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={r['id']}_{str(d).upper()}"],
                timeout=6.0,
            )
    _save_meta([])
    _write_diverts_to_hosts([])
    return True, "cleared all custom firewall & divert rules"
