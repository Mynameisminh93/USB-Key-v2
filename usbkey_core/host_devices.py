"""10-Host-Device Registry stored on the USB key.

Allows ONE USB security key to be used across up to 10 host computers (PCs / laptops),
recording each host's hardware `host_id` and `model`.
- New host PCs can ONLY be enrolled while unlocked + holding Enter continuously for 15 seconds.
- When an attack is detected on a host PC, that host is automatically removed, blocklisted in
  `revoked_hosts`, and the USB key stops responding to that host completely.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
import platform
import shutil
import subprocess
import uuid
from typing import Any, Dict, Optional, Tuple

from . import ENROLL_HOLD_SECONDS, MAX_DEVICES
from .security import HoldTimer


@dataclass(frozen=True)
class HostIdentity:
    host_id: str
    hostname: str
    model: str
    os_name: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def _read_first_line(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def get_current_host_identity() -> HostIdentity:
    """Collect a stable hardware `host_id` and `model` for the current PC/laptop."""
    system = platform.system().lower()
    hostname = platform.node() or "unknown-host"
    raw_id = ""
    model = ""

    if system == "linux":
        raw_id = _read_first_line("/etc/machine-id") or _read_first_line("/var/lib/dbus/machine-id")
        vendor = _read_first_line("/sys/devices/virtual/dmi/id/sys_vendor")
        product = _read_first_line("/sys/devices/virtual/dmi/id/product_name")
        model = f"{vendor} {product}".strip()
    elif system == "darwin":
        if shutil.which("ioreg"):
            res = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True, text=True, timeout=5, check=False)
            for line in res.stdout.splitlines():
                if "IOPlatformUUID" in line:
                    raw_id = line.split('"')[-2]
        if shutil.which("sysctl"):
            res = subprocess.run(["sysctl", "-n", "hw.model"], capture_output=True, text=True, timeout=5, check=False)
            model = res.stdout.strip()
    elif system == "windows":
        try:
            import winreg  # type: ignore
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                raw_id, _ = winreg.QueryValueEx(key, "MachineGuid")
        except Exception:
            pass
        try:
            import wmi  # type: ignore
            cs = wmi.WMI().Win32_ComputerSystem()[0]
            model = f"{cs.Manufacturer} {cs.Model}".strip()
        except Exception:
            pass

    if not raw_id:
        raw_id = f"{hostname}:{uuid.getnode()}"
    if not model:
        model = f"{platform.system()} {platform.machine()}"

    host_hash = hashlib.sha256(f"{system}|{raw_id}".encode("utf-8")).hexdigest()[:24].upper()
    return HostIdentity(
        host_id=f"HOST-{host_hash}",
        hostname=hostname,
        model=model,
        os_name=platform.system(),
    )


class HostDeviceRegistry:
    """Stored ON the USB key (`<usb>/USBKeyStorage/authorized_hosts.json`) — allows up to 10 host PCs."""

    def __init__(self, usb_root: str, max_hosts: int = MAX_DEVICES) -> None:
        self.usb_root = usb_root
        self.max_hosts = int(max_hosts)
        self.storage_dir = os.path.join(usb_root, "USBKeyStorage")
        os.makedirs(self.storage_dir, exist_ok=True)
        self.registry_path = os.path.join(self.storage_dir, "authorized_hosts.json")
        self.data: Dict[str, Any] = self._load_or_init()

    def _load_or_init(self) -> Dict[str, Any]:
        if os.path.exists(self.registry_path):
            with open(self.registry_path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        state = {"version": 2, "max_hosts": self.max_hosts, "hosts": {}, "revoked_hosts": {}}
        self._save(state)
        return state

    def _save(self, payload: Dict[str, Any]) -> None:
        with open(self.registry_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)

    def save(self) -> None:
        self._save(self.data)

    def host_count(self) -> int:
        return len(self.data["hosts"])

    def is_revoked(self, host_id: str) -> bool:
        return host_id in self.data["revoked_hosts"]

    def is_authorized(self, host_id: str) -> bool:
        return host_id in self.data["hosts"] and not self.is_revoked(host_id)

    def should_respond_to_host(self, host_id: str) -> bool:
        """Return False if this host PC was revoked due to an attack (stop responding completely)."""
        return not self.is_revoked(host_id)

    def can_enroll_host(self, host: HostIdentity, is_unlocked: bool) -> Tuple[bool, str]:
        if self.is_revoked(host.host_id):
            return False, "Host device is permanently revoked and ignored."
        if not is_unlocked:
            return False, "Host enrollment is only allowed while unlocked."
        if host.host_id in self.data["hosts"]:
            return False, "Host device is already enrolled."
        if self.host_count() >= self.max_hosts:
            return False, f"Maximum limit of {self.max_hosts} authorized host devices reached."
        return True, "Eligible for host enrollment."

    def enroll_host(
        self,
        host: HostIdentity,
        is_unlocked: bool,
        hold_timer: Optional[HoldTimer] = None,
        require_hold: bool = True,
    ) -> Dict[str, Any]:
        """Authorize a new host PC on this USB key (requires unlocked state + 15-second Enter hold)."""
        allowed, reason = self.can_enroll_host(host, is_unlocked=is_unlocked)
        if not allowed:
            raise PermissionError(reason)
        if require_hold and (hold_timer is None or not hold_timer.is_complete()):
            rem = hold_timer.remaining() if hold_timer else ENROLL_HOLD_SECONDS
            raise PermissionError(f"Hold Enter for {ENROLL_HOLD_SECONDS:.0f}s to authorize this PC ({rem:.1f}s left).")

        now = datetime.now(timezone.utc).isoformat()
        rec = {
            **host.to_dict(),
            "added_at": now,
            "last_seen": now,
        }
        self.data["hosts"][host.host_id] = rec
        self.save()
        return rec

    def revoke_host_on_attack(self, host: HostIdentity, reason: str) -> Dict[str, Any]:
        """Automatically remove attacking host PC and stop responding to it permanently."""
        self.data["hosts"].pop(host.host_id, None)
        rec = {
            **host.to_dict(),
            "reason": reason,
            "revoked_at": datetime.now(timezone.utc).isoformat(),
        }
        self.data["revoked_hosts"][host.host_id] = rec
        self.save()
        return rec
