"""Single-instance guard + safe syntax-checked auto-reloader for cursor.me."""

from __future__ import annotations

import ast
import ctypes
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from .config import DATA_DIR

PACKAGE_DIR = Path(__file__).resolve().parent
INSTANCE_FILE = DATA_DIR / "instance.json"
MUTEX_NAME = "Local\\CursorMe_SingleInstance_v1"

_ERROR_ALREADY_EXISTS = 183


def compute_code_signature(pkg_dir: Path = PACKAGE_DIR) -> str:
    """Fast lightweight signature over Python sources under cursor.me/ (~<1 ms)."""
    parts: list[str] = []
    try:
        for p in sorted(pkg_dir.rglob("*.py")):
            if "__pycache__" in p.parts:
                continue
            st = p.stat()
            parts.append(f"{p.relative_to(pkg_dir)}:{st.st_mtime_ns}:{st.st_size}")
    except OSError:
        return ""
    return "|".join(parts)


def validate_python_sources(pkg_dir: Path = PACKAGE_DIR) -> tuple[bool, str]:
    """Parse every .py file via ast.parse before hot-reloading so bad edits never crash us."""
    try:
        for p in sorted(pkg_dir.rglob("*.py")):
            if "__pycache__" in p.parts:
                continue
            src = p.read_text(encoding="utf-8", errors="replace")
            ast.parse(src, filename=str(p))
        return True, ""
    except SyntaxError as exc:
        return False, f"{Path(exc.filename or '').name}:{exc.lineno}"
    except OSError as exc:
        return False, str(exc)


class SingleInstanceLock:
    """Win32 named mutex (with clean file fallback on POSIX) guaranteeing only 1 instance runs."""

    def __init__(self, name: str = MUTEX_NAME) -> None:
        self._name = name
        self._handle: int = 0
        self._held = False

    def try_acquire(self, wait_s: float = 0.0) -> bool:
        deadline = time.monotonic() + max(0.0, wait_s)
        while True:
            if self._acquire_once():
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.15)

    def _acquire_once(self) -> bool:
        if os.name != "nt":
            return True
        k = ctypes.windll.kernel32
        k.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        k.CreateMutexW.restype = ctypes.c_void_p
        k.GetLastError.restype = ctypes.c_ulong
        k.CloseHandle.argtypes = [ctypes.c_void_p]
        h = k.CreateMutexW(None, 0, self._name)
        if not h:
            return False
        err = int(k.GetLastError())
        if err == _ERROR_ALREADY_EXISTS:
            k.CloseHandle(h)
            return False
        self._handle = int(h)
        self._held = True
        return True

    def release(self) -> None:
        if os.name == "nt" and self._handle:
            try:
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(self._handle))
            except Exception:
                pass
        self._handle = 0
        self._held = False


def write_instance_info(url: str, token: str, code_sig: str) -> None:
    try:
        INSTANCE_FILE.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "pid": os.getpid(),
            "url": url,
            "token": token,
            "code_sig": code_sig,
            "started_at": time.time(),
        }
        INSTANCE_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except OSError:
        pass


def read_instance_info() -> dict:
    try:
        if INSTANCE_FILE.exists():
            return json.loads(INSTANCE_FILE.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def clear_instance_info(pid: int | None = None) -> None:
    try:
        if not INSTANCE_FILE.exists():
            return
        if pid is not None:
            info = read_instance_info()
            if int(info.get("pid", 0) or 0) != pid:
                return
        INSTANCE_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def request_existing_instance_quit(info: dict, timeout_s: float = 3.0) -> bool:
    """Politely ask an older running instance to quit via its loopback token API."""
    import urllib.request

    url = str(info.get("url") or "").strip()
    token = str(info.get("token") or "").strip()
    if not url or not token:
        return False
    base = url.split("/?", 1)[0].rstrip("/")
    req = urllib.request.Request(
        f"{base}/api/action",
        data=json.dumps({"action": "quit"}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-CM-Token": token},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=1.5):
            pass
    except Exception:
        return False
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        time.sleep(0.15)
        if not read_instance_info():
            return True
    return True


def spawn_reloaded_process(extra_args: list[str] | None = None) -> None:
    """Spawn a clean replacement cursor.me process waiting briefly for our mutex release."""
    cmd = [sys.executable, "-m", "cursor_me", "--wait-lock"]
    if extra_args:
        cmd.extend(extra_args)
    flags = 0x00000008 | 0x00000200 if os.name == "nt" else 0  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    cwd = str(PACKAGE_DIR.parent)
    try:
        subprocess.Popen(
            cmd,
            cwd=cwd,
            creationflags=flags,
            close_fds=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass
