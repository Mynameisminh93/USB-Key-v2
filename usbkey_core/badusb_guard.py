"""BadUSB & Rogue Device Guard: monitors USB VID:PID fingerprints while locked."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import os
import platform
import shutil
import subprocess
from typing import Dict, List, Set

from .storage import ConfigStore


@dataclass(frozen=True)
class USBFingerprint:
    vid: str
    pid: str
    name: str
    device_class: str = ""

    @property
    def vid_pid(self) -> str:
        return f"{self.vid.lower()}:{self.pid.lower()}"

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def enumerate_usb_fingerprints() -> List[USBFingerprint]:
    """Enumerate connected USB VID:PID hardware fingerprints across Linux, Windows, and macOS."""
    system = platform.system().lower()
    results: List[USBFingerprint] = []

    if system == "linux":
        sys_usb = "/sys/bus/usb/devices"
        if os.path.isdir(sys_usb):
            for entry in sorted(os.listdir(sys_usb)):
                base = os.path.join(sys_usb, entry)
                vid_path = os.path.join(base, "idVendor")
                pid_path = os.path.join(base, "idProduct")
                if not (os.path.isfile(vid_path) and os.path.isfile(pid_path)):
                    continue
                try:
                    vid = open(vid_path, "r", encoding="utf-8").read().strip()
                    pid = open(pid_path, "r", encoding="utf-8").read().strip()
                    prod_path = os.path.join(base, "product")
                    name = open(prod_path, "r", encoding="utf-8").read().strip() if os.path.isfile(prod_path) else f"USB {vid}:{pid}"
                    cls_path = os.path.join(base, "bDeviceClass")
                    dcls = open(cls_path, "r", encoding="utf-8").read().strip() if os.path.isfile(cls_path) else ""
                    results.append(USBFingerprint(vid=vid, pid=pid, name=name, device_class=dcls))
                except OSError:
                    continue
    elif system == "windows":
        try:
            import wmi  # type: ignore
            for dev in wmi.WMI().Win32_PnPEntity():
                pnp = getattr(dev, "PNPDeviceID", "") or ""
                if "VID_" in pnp and "PID_" in pnp:
                    vid = pnp.split("VID_")[1][:4]
                    pid = pnp.split("PID_")[1][:4]
                    results.append(USBFingerprint(vid=vid, pid=pid, name=getattr(dev, "Name", "") or "USB Device"))
        except Exception:
            pass
    elif system == "darwin" and shutil.which("system_profiler"):
        try:
            res = subprocess.run(["system_profiler", "SPUSBDataType"], capture_output=True, text=True, timeout=5, check=False)
            vid = pid = ""
            for line in res.stdout.splitlines():
                s = line.strip()
                if s.startswith("Vendor ID:"):
                    vid = s.split(":", 1)[1].strip().split()[0].replace("0x", "")
                elif s.startswith("Product ID:"):
                    pid = s.split(":", 1)[1].strip().split()[0].replace("0x", "")
                    if vid and pid:
                        results.append(USBFingerprint(vid=vid, pid=pid, name=f"USB {vid}:{pid}"))
                        vid = pid = ""
        except Exception:
            pass

    return results


class BadUSBGuard:
    """Maintains a trusted VID:PID baseline and flags unknown/rogue USB devices inserted while locked."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def snapshot_trusted_baseline(self, devices: List[USBFingerprint]) -> List[str]:
        trusted = sorted({d.vid_pid for d in devices})
        self.store.data["trusted_usb_vid_pids"] = trusted
        self.store.log_event("BADUSB_BASELINE_UPDATED", count=len(trusted))
        self.store.save()
        return trusted

    def detect_rogue_devices(self, current: List[USBFingerprint], is_locked: bool) -> List[USBFingerprint]:
        """Return any USB devices whose VID:PID is not in the trusted baseline while the PC is locked."""
        if not is_locked:
            return []
        trusted: Set[str] = set(self.store.data.get("trusted_usb_vid_pids", []))
        if not trusted:
            return []
        rogues = [d for d in current if d.vid_pid not in trusted]
        for r in rogues:
            self.store.log_event("BADUSB_ROGUE_DEVICE_DETECTED", vid_pid=r.vid_pid, name=r.name)
        if rogues:
            self.store.save()
        return rogues
