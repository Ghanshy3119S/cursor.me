"""Early-beta diagnostics, update checker, license info, and privacy-safe bug reporting.

Copyright (c) 2026 ghanshyamnishad.me. All rights reserved.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .config import (
    APP_CHANNEL,
    APP_COPYRIGHT,
    APP_GITHUB_URL,
    APP_NAME,
    APP_PUBLISHER,
    APP_UPDATE_URL,
    APP_VERSION,
    APP_WEBSITE,
    DATA_DIR,
    GITHUB_REPO,
    LOGS_DIR,
)

REPORTS_DIR = DATA_DIR / "reports"
_SECRET_SCRUB_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{16,}|"
    r"CME-(?:PRO|TEAM)-[A-Z0-9]{4}-[A-Z0-9]{4}|"
    r"(?:password|passwd|token|secret|apikey|api_key)\s*[=:]\s*\S+)",
    re.IGNORECASE,
)


def _scrub(text: str) -> str:
    return _SECRET_SCRUB_RE.sub("[redacted]", text or "")


def _parse_ver(v: str) -> tuple[tuple[int, int, int], int, int]:
    """Compare SemVer strings cleanly: 1.0.0 > 1.0.0-beta.2 > 1.0.0-beta.1."""
    s = str(v or "").strip().lstrip("vV")
    core_part, _, pre_part = s.partition("-")
    nums = [int(n) for n in re.findall(r"\d+", core_part)[:3]]
    while len(nums) < 3:
        nums.append(0)
    if not pre_part:
        return (nums[0], nums[1], nums[2]), 1, 0
    pre_nums = re.findall(r"\d+", pre_part)
    pre_n = int(pre_nums[-1]) if pre_nums else 0
    return (nums[0], nums[1], nums[2]), 0, pre_n


def _sha256_of_self() -> str:
    if not getattr(sys, "frozen", False):
        return "dev-source"
    try:
        h = hashlib.sha256()
        with Path(sys.executable).open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "unavailable"


def get_about_and_license_info(license_store: Any, elevated_admin: bool = False) -> dict[str, Any]:
    """Return full structured package, copyright, integrity, and license info."""
    lic = license_store.get_status() if license_store is not None else {
        "signed_in": False, "plan": "unlicensed", "email": "", "name": "",
        "license_key_masked": "", "trial_days_left": 0, "verification": "local-offline",
    }
    is_frozen = bool(getattr(sys, "frozen", False))
    return {
        "app": APP_NAME,
        "version": APP_VERSION,
        "channel": APP_CHANNEL,
        "publisher": APP_PUBLISHER,
        "copyright": APP_COPYRIGHT,
        "website": APP_WEBSITE,
        "github_repo": GITHUB_REPO,
        "github_url": APP_GITHUB_URL,
        "build_mode": "standalone-exe" if is_frozen else "source-dev",
        "exe_path": sys.executable,
        "exe_sha256": _sha256_of_self(),
        "data_dir": str(DATA_DIR),
        "reports_dir": str(REPORTS_DIR),
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "admin": bool(elevated_admin),
        "license": lic,
        "signed_note": "SHA-256 package integrity check active. Authenticode signing requires an EV/OV certificate.",
        "cursor_theme_credit": "MacOS Pack cursor artwork by jimmyxd2 (ko-fi.com/jimmyxd2), antiden (vk.com/antiden), and mac-cursors.netlify.app. Not affiliated with or endorsed by Apple Inc.",
    }


def check_app_updates(
    current_version: str = APP_VERSION,
    update_url: str = APP_UPDATE_URL,
    timeout_s: float = 4.0,
) -> dict[str, Any]:
    """Check GitHub Releases API (or HTTPS version.json) without sending personal data."""
    url = (update_url or "").strip()
    if not url.startswith("https://"):
        return {
            "ok": False,
            "status": "invalid_url",
            "current": current_version,
            "latest": current_version,
            "website": APP_WEBSITE,
            "github_url": APP_GITHUB_URL,
            "message": "update url must use https://",
        }
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"cursor.me/{current_version} (+{APP_WEBSITE})",
            "Accept": "application/vnd.github+json, application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read(131072).decode("utf-8", errors="replace")
        data = json.loads(raw)

        # Support both GitHub Releases API JSON and plain version.json
        if isinstance(data, dict) and "tag_name" in data:
            latest = str(data.get("tag_name") or current_version).strip().lstrip("vV")
            notes = str(data.get("body") or "").strip().splitlines()
            notes_txt = " ".join(ln.strip(" -#") for ln in notes[:4] if ln.strip())[:280]
            release_page = str(data.get("html_url") or f"{APP_GITHUB_URL}/releases/latest")
            dl_url = release_page
            for asset in (data.get("assets") or []):
                aname = str(asset.get("name") or "").lower()
                aurl = str(asset.get("browser_download_url") or "")
                if aurl.startswith("https://") and aname.endswith(".exe") and "setup" in aname:
                    dl_url = aurl
                    break
            else:
                for asset in (data.get("assets") or []):
                    aurl = str(asset.get("browser_download_url") or "")
                    if aurl.startswith("https://") and str(asset.get("name") or "").lower().endswith(".exe"):
                        dl_url = aurl
                        break
        else:
            latest = str((data or {}).get("version") or current_version).strip().lstrip("vV")
            notes_txt = str((data or {}).get("notes") or "").strip()[:280]
            dl_url = str((data or {}).get("download_url") or APP_WEBSITE)
            release_page = dl_url

        if not dl_url.startswith("https://"):
            dl_url = APP_WEBSITE
        if not release_page.startswith("https://"):
            release_page = APP_WEBSITE

        if _parse_ver(latest) > _parse_ver(current_version):
            return {
                "ok": True,
                "status": "update_available",
                "current": current_version,
                "latest": latest,
                "notes": notes_txt,
                "download_url": dl_url,
                "release_url": release_page,
                "website": APP_WEBSITE,
                "github_url": APP_GITHUB_URL,
                "message": f"update available on GitHub: v{latest} (current v{current_version})",
            }
        return {
            "ok": True,
            "status": "up_to_date",
            "current": current_version,
            "latest": latest,
            "notes": notes_txt,
            "download_url": dl_url,
            "release_url": release_page,
            "website": APP_WEBSITE,
            "github_url": APP_GITHUB_URL,
            "message": f"cursor.me v{current_version} is up to date (GitHub: {GITHUB_REPO})",
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            msg = f"early beta v{current_version} — no GitHub release published yet ({GITHUB_REPO})"
        elif exc.code == 403:
            msg = f"GitHub API rate limit hit (HTTP 403) — try again shortly or visit {APP_WEBSITE}"
        else:
            msg = f"early beta v{current_version} — GitHub update check returned HTTP {exc.code}"
        return {
            "ok": True,
            "status": "not_published",
            "current": current_version,
            "latest": current_version,
            "website": APP_WEBSITE,
            "github_url": APP_GITHUB_URL,
            "message": msg,
        }
    except Exception:
        return {
            "ok": True,
            "status": "offline",
            "current": current_version,
            "latest": current_version,
            "website": APP_WEBSITE,
            "github_url": APP_GITHUB_URL,
            "message": f"early beta v{current_version} — offline (could not reach GitHub Releases)",
        }


def build_bug_report(
    summary: str,
    steps: str = "",
    area: str = "general",
    severity: str = "normal",
    include_logs: bool = True,
    snap: Any = None,
    license_store: Any = None,
) -> dict[str, Any]:
    """Generate and save a privacy-safe, secret-scrubbed early-beta bug report bundle."""
    clean_summary = _scrub((summary or "").strip())[:300]
    if not clean_summary:
        return {"ok": False, "message": "enter a short bug summary first"}
    clean_steps = _scrub((steps or "").strip())[:2000]
    clean_area = re.sub(r"[^a-z0-9_-]", "", (area or "general").lower())[:24] or "general"
    clean_sev = severity if severity in ("low", "normal", "high", "crash") else "normal"

    err_tail = ""
    if include_logs:
        log_path = LOGS_DIR / "runtime_errors.log"
        if log_path.exists():
            try:
                lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-45:]
                err_tail = _scrub("\n".join(lines))
            except OSError:
                err_tail = "(failed reading runtime_errors.log)"

    cursor_scheme = ""
    cursor_size = 0
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Cursors") as k:
                cursor_scheme = str(winreg.QueryValueEx(k, "")[0] or "")
                cursor_size = int(winreg.QueryValueEx(k, "CursorBaseSize")[0] or 32)
        except Exception:
            pass

    lic = license_store.get_status() if license_store is not None else {}
    report_obj = {
        "app": APP_NAME,
        "version": APP_VERSION,
        "channel": APP_CHANNEL,
        "copyright": APP_COPYRIGHT,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "area": clean_area,
        "severity": clean_sev,
        "summary": clean_summary,
        "steps_to_reproduce": clean_steps,
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "arch": platform.machine(),
            "build_mode": "standalone-exe" if getattr(sys, "frozen", False) else "source-dev",
            "admin": bool(getattr(snap, "elevated_admin", False)) if snap else False,
            "plan": str(lic.get("plan") or "unknown"),
            "cursor_scheme": cursor_scheme,
            "cursor_size": cursor_size,
            "active_connections_count": int(getattr(snap, "total_connections", 0)) if snap else 0,
            "external_connections_count": int(getattr(snap, "external_connections", 0)) if snap else 0,
            "open_alerts": int(getattr(snap, "active_alert_count", 0)) if snap else 0,
            "lockdown_active": bool(getattr(snap, "lockdown_active", False)) if snap else False,
        },
        "runtime_error_tail": err_tail,
        "privacy_note": "No raw clipboard text, license keys, API secrets, remote IPs, or LAN MAC addresses are included.",
    }

    md_lines = [
        f"# cursor.me Bug Report ({APP_VERSION} / {APP_CHANNEL})",
        f"- **Area**: {clean_area}  |  **Severity**: {clean_sev}",
        f"- **Summary**: {clean_summary}",
        f"- **Steps**: {clean_steps or '(not provided)'}",
        f"- **OS**: {report_obj['environment']['os']} ({report_obj['environment']['arch']})",
        f"- **Mode**: {report_obj['environment']['build_mode']} | **Admin**: {report_obj['environment']['admin']} | **Plan**: {report_obj['environment']['plan']}",
        f"- **Cursor**: {cursor_scheme or 'default'} ({cursor_size}px)",
        f"- **Counters**: {report_obj['environment']['external_connections_count']} ext / {report_obj['environment']['open_alerts']} alerts",
    ]
    if err_tail:
        md_lines.extend(["", "## runtime_errors.log (scrubbed tail)", "```", err_tail, "```"])
    md_text = "\n".join(md_lines)

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts_tag = time.strftime("%Y%m%d_%H%M%S")
    txt_path = REPORTS_DIR / f"cursor_me_bug_{ts_tag}.txt"
    json_path = REPORTS_DIR / f"cursor_me_bug_{ts_tag}.json"
    try:
        json_path.write_text(json.dumps(report_obj, indent=2), encoding="utf-8")
        txt_path.write_text(md_text, encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "message": f"failed saving bug report: {exc}"}

    return {
        "ok": True,
        "path": str(txt_path),
        "json_path": str(json_path),
        "filename": txt_path.name,
        "report_text": md_text,
        "message": f"saved bug report: {txt_path.name}",
    }
