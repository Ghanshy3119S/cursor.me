"""Offline-verifiable licensing & sign-in store for cursor.me.

Note:
- Client-side checksummed license keys (`CME-PRO-XXXX-YYYY` / `CME-TEAM-XXXX-YYYY`) verify
  locally with zero external network call. This module is designed so a remote HTTPS
  activation endpoint can be plugged in later without changing UI contracts.
- Never silently transmits user emails or keys anywhere.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from .config import DATA_DIR

LICENSE_FILE = DATA_DIR / "license.json"
TRIAL_DAYS = 7
_KEY_SALT = b"cursor.me::v1::checksum-salt"
_KEY_RE = re.compile(r"^CME-(PRO|TEAM)-([A-Z0-9]{4})-([A-Z0-9]{4})$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _checksum4(tier: str, code: str) -> str:
    digest = hashlib.sha256(_KEY_SALT + f"{tier.upper()}:{code.upper()}".encode("utf-8")).hexdigest().upper()
    return digest[:4]


def generate_license_key(tier: str = "PRO", code: str | None = None) -> str:
    """Generate a valid checksummed cursor.me license key (`CME-PRO-XXXX-YYYY`)."""
    t = "TEAM" if (tier or "").upper() == "TEAM" else "PRO"
    if code:
        clean_code = re.sub(r"[^A-Z0-9]", "", code.upper())[:4].ljust(4, "0")
    else:
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        clean_code = "".join(secrets.choice(alphabet) for _ in range(4))
    return f"CME-{t}-{clean_code}-{_checksum4(t, clean_code)}"


def validate_license_key(key: str) -> tuple[bool, str, str]:
    """Validate license key format & SHA-256 check segment -> (ok, tier_or_empty, error_msg)."""
    raw = (key or "").strip().upper()
    m = _KEY_RE.match(raw)
    if not m:
        return False, "", "expected format: CME-PRO-XXXX-YYYY"
    tier, code, chk = m.group(1), m.group(2), m.group(3)
    if chk != _checksum4(tier, code):
        return False, "", "invalid license checksum"
    return True, tier.lower(), ""


def mask_license_key(key: str) -> str:
    raw = (key or "").strip().upper()
    m = _KEY_RE.match(raw)
    if not m:
        return ""
    return f"CME-{m.group(1)}-••••-{m.group(3)}"


class LicenseStore:
    """Thread-safe local license/account persistence inside DATA_DIR/license.json."""

    def __init__(self, path: Path = LICENSE_FILE) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.data: dict[str, Any] = self._default()
        self.load()

    @staticmethod
    def _default() -> dict[str, Any]:
        return {
            "signed_in": False,
            "plan": "unlicensed",  # unlicensed | community | trial | pro | team
            "email": "",
            "name": "",
            "license_key_masked": "",
            "trial_started_at": 0.0,
            "activated_at": 0.0,
            "onboarding_completed": False,
        }

    def load(self) -> None:
        with self._lock:
            if not self.path.exists():
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    merged = self._default()
                    merged.update(raw)
                    self.data = merged
            except (OSError, json.JSONDecodeError):
                pass

    def _save_unlocked(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            plan = str(self.data.get("plan") or "unlicensed")
            trial_left_days = 0
            if plan == "trial":
                started = float(self.data.get("trial_started_at") or 0.0)
                if started > 0:
                    elapsed_days = (time.time() - started) / 86400.0
                    trial_left_days = max(0, int(TRIAL_DAYS - elapsed_days + 0.999))
            return {
                "signed_in": bool(self.data.get("signed_in", False)),
                "plan": plan,
                "email": str(self.data.get("email") or ""),
                "name": str(self.data.get("name") or ""),
                "license_key_masked": str(self.data.get("license_key_masked") or ""),
                "trial_days_left": trial_left_days,
                "onboarding_completed": bool(self.data.get("onboarding_completed", False)),
                "verification": "local-offline",
            }

    def sign_in(self, email: str, name: str = "", license_key: str = "") -> tuple[bool, str]:
        mail = (email or "").strip().lower()
        if not _EMAIL_RE.match(mail):
            return False, "enter a valid email address"
        key_clean = (license_key or "").strip().upper()
        if key_clean:
            ok, tier, err = validate_license_key(key_clean)
            if not ok:
                return False, err
            plan = tier
            masked = mask_license_key(key_clean)
        else:
            plan = "community"
            masked = ""
        with self._lock:
            self.data["signed_in"] = True
            self.data["email"] = mail
            self.data["name"] = (name or mail.split("@", 1)[0]).strip()[:40]
            self.data["plan"] = plan
            self.data["license_key_masked"] = masked
            self.data["activated_at"] = time.time()
            self._save_unlocked()
        return True, f"signed in as {mail} ({plan})"

    def activate_key(self, license_key: str, email: str = "") -> tuple[bool, str]:
        ok, tier, err = validate_license_key(license_key)
        if not ok:
            return False, err
        mail = (email or "").strip().lower()
        with self._lock:
            self.data["signed_in"] = True
            self.data["plan"] = tier
            if mail and _EMAIL_RE.match(mail):
                self.data["email"] = mail
            self.data["license_key_masked"] = mask_license_key(license_key)
            self.data["activated_at"] = time.time()
            self._save_unlocked()
        return True, f"license activated ({tier.upper()})"

    def start_trial(self, email: str = "") -> tuple[bool, str]:
        with self._lock:
            if float(self.data.get("trial_started_at") or 0.0) <= 0:
                self.data["trial_started_at"] = time.time()
            self.data["signed_in"] = True
            self.data["plan"] = "trial"
            if email and _EMAIL_RE.match(email.strip().lower()):
                self.data["email"] = email.strip().lower()
            self.data["activated_at"] = time.time()
            self._save_unlocked()
        return True, f"started {TRIAL_DAYS}-day pro trial (local)"

    def start_community(self) -> tuple[bool, str]:
        with self._lock:
            self.data["signed_in"] = True
            self.data["plan"] = "community"
            self.data["activated_at"] = time.time()
            self._save_unlocked()
        return True, "community edition active"

    def set_onboarding_completed(self, done: bool = True) -> None:
        with self._lock:
            self.data["onboarding_completed"] = bool(done)
            self._save_unlocked()

    def sign_out(self) -> None:
        with self._lock:
            keep_onboard = bool(self.data.get("onboarding_completed", False))
            self.data = self._default()
            self.data["onboarding_completed"] = keep_onboard
            self._save_unlocked()
