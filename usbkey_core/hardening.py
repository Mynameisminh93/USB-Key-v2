"""Hardening utilities: Duress PIN, Inactivity Auto-Lock, Clipboard Auto-Clear, and Windows Service helper."""

from __future__ import annotations

import ctypes
import platform
import shutil
import subprocess
import threading
import time
from typing import Callable, Optional

from .crypto import hash_pin, verify_pin
from .storage import ConfigStore


class DuressPinManager:
    """Manages an optional Duress (panic) PIN that silently triggers dismount, alert, and lock."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def set_duress_pin(self, pin: str) -> None:
        self.store.data["duress_pin"] = hash_pin(pin)
        self.store.log_event("DURESS_PIN_UPDATED")
        self.store.save()

    def is_duress_pin(self, pin: str) -> bool:
        record = self.store.data.get("duress_pin")
        if not record:
            return False
        return verify_pin(pin, record)


def get_system_idle_seconds() -> Optional[float]:
    """Return OS user idle time in seconds (Windows, macOS, Linux), or None if unavailable."""
    system = platform.system().lower()
    try:
        if system == "windows":
            class LASTINPUTINFO(ctypes.Structure):
                _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

            lii = LASTINPUTINFO()
            lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
            if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):  # type: ignore[attr-defined]
                millis = ctypes.windll.kernel32.GetTickCount() - lii.dwTime  # type: ignore[attr-defined]
                return max(0.0, millis / 1000.0)
        elif system == "linux" and shutil.which("xprintidle"):
            res = subprocess.run(["xprintidle"], capture_output=True, text=True, timeout=3, check=False)
            if res.returncode == 0 and res.stdout.strip().isdigit():
                return int(res.stdout.strip()) / 1000.0
        elif system == "darwin" and shutil.which("ioreg"):
            res = subprocess.run(
                ["ioreg", "-c", "IOHIDSystem"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            for line in res.stdout.splitlines():
                if "HIDIdleTime" in line and "=" in line:
                    ns = int(line.split("=")[-1].strip())
                    return ns / 1e9
    except Exception:
        return None
    return None


class InactivityWatchdog:
    """Triggers auto-lock when idle time exceeds configured threshold (0 = disabled)."""

    def __init__(
        self,
        timeout_seconds: float = 0.0,
        idle_provider: Callable[[], Optional[float]] = get_system_idle_seconds,
    ) -> None:
        self.timeout_seconds = float(timeout_seconds)
        self._idle_provider = idle_provider

    def should_lock(self) -> bool:
        if self.timeout_seconds <= 0:
            return False
        idle = self._idle_provider()
        return idle is not None and idle >= self.timeout_seconds


def copy_with_auto_clear(text: str, clear_after_seconds: float = 20.0, tk_root=None) -> None:
    """Copy sensitive text (TOTP/key) to clipboard and wipe it automatically after `clear_after_seconds`."""
    if tk_root is not None:
        tk_root.clipboard_clear()
        tk_root.clipboard_append(text)
        tk_root.update()
        tk_root.after(int(clear_after_seconds * 1000), lambda: _clear_tk_clipboard(tk_root, text))
        return

    # CLI fallback (pbcopy / xclip / clip)
    system = platform.system().lower()
    cmd = None
    if system == "windows":
        cmd = ["clip"]
    elif system == "darwin" and shutil.which("pbcopy"):
        cmd = ["pbcopy"]
    elif system == "linux" and shutil.which("xclip"):
        cmd = ["xclip", "-selection", "clipboard"]
    if not cmd:
        return

    subprocess.run(cmd, input=text, text=True, check=False)

    def _wipe() -> None:
        time.sleep(clear_after_seconds)
        subprocess.run(cmd, input="", text=True, check=False)

    threading.Thread(target=_wipe, daemon=True).start()


def _clear_tk_clipboard(tk_root, expected: str) -> None:
    try:
        if tk_root.clipboard_get() == expected:
            tk_root.clipboard_clear()
    except Exception:
        pass


def build_windows_service_commands(exe_path: str, service_name: str = "USBKeySecurityService") -> list[list[str]]:
    """Return `sc.exe` commands to register and start USB-Key as a hardened Windows Service."""
    bin_path = f'"{exe_path}" --headless'
    return [
        ["sc.exe", "create", service_name, f"binPath= {bin_path}", "start= auto", 'DisplayName= "USB-Key v2 Security Service"'],
        ["sc.exe", "description", service_name, "Hardware-bound USB-Key security monitor with VeraCrypt & Windows Hello."],
        ["sc.exe", "failure", service_name, "reset= 60", "actions= restart/5000/restart/5000/restart/5000"],
        ["sc.exe", "start", service_name],
    ]
