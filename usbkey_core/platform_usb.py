"""Cross-platform USB mass-storage enumeration and OS workstation locking.

Supports Windows, Linux, and macOS with drive-letter-independent hardware IDs.
"""

from __future__ import annotations

from dataclasses import dataclass
import ctypes
import json
import os
import platform
import plistlib
import shutil
import subprocess
from typing import List, Optional


KEYFILE_NAME = ".usbkey_v2.json"


@dataclass(frozen=True)
class USBDevice:
    """Represents a connected, mounted USB mass-storage device."""

    device_id: str
    model: str
    mount_point: str
    serial: str = ""
    vendor: str = ""

    @property
    def keyfile_path(self) -> str:
        return os.path.join(self.mount_point, KEYFILE_NAME)


def get_os_name() -> str:
    return platform.system().lower()


def _list_usb_windows() -> List[USBDevice]:
    devices: List[USBDevice] = []
    try:
        import wmi  # type: ignore
    except ImportError:
        return devices

    c = wmi.WMI()
    for drive in c.Win32_DiskDrive():
        pnp_id = getattr(drive, "PNPDeviceID", "") or ""
        interface = (getattr(drive, "InterfaceType", "") or "").upper()
        if "USB" not in pnp_id.upper() and interface != "USB":
            continue
        serial = (getattr(drive, "SerialNumber", "") or "").strip()
        model = (getattr(drive, "Model", "") or getattr(drive, "Caption", "") or "Unknown USB").strip()
        device_id = f"WIN:{pnp_id.strip()}" if pnp_id.strip() else f"WIN:{model}:{serial}"
        for partition in drive.associators("Win32_DiskDriveToDiskPartition"):
            for logical_disk in partition.associators("Win32_LogicalDiskToPartition"):
                mount_point = f"{logical_disk.DeviceID}\\"
                devices.append(
                    USBDevice(
                        device_id=device_id,
                        model=model,
                        mount_point=mount_point,
                        serial=serial,
                    )
                )
    return devices


def _list_usb_linux() -> List[USBDevice]:
    devices: List[USBDevice] = []
    lsblk = shutil.which("lsblk")
    if not lsblk:
        return devices
    try:
        result = subprocess.run(
            [lsblk, "-J", "-o", "NAME,MOUNTPOINT,TRAN,SERIAL,MODEL,VENDOR,HOTPLUG"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return devices
        data = json.loads(result.stdout)
    except Exception:
        return devices

    def walk(nodes: list, parent_meta: dict) -> None:
        for node in nodes:
            tran = (node.get("tran") or parent_meta.get("tran") or "").lower()
            serial = (node.get("serial") or parent_meta.get("serial") or "").strip()
            model = (node.get("model") or parent_meta.get("model") or "Unknown USB").strip()
            vendor = (node.get("vendor") or parent_meta.get("vendor") or "").strip()
            meta = {"tran": tran, "serial": serial, "model": model, "vendor": vendor}

            mountpoint = node.get("mountpoint")
            if tran == "usb" and mountpoint:
                stable_id = serial or f"{vendor}:{model}:{node.get('name', '')}"
                devices.append(
                    USBDevice(
                        device_id=f"LINUX:{stable_id}",
                        model=f"{vendor} {model}".strip() or "Unknown USB",
                        mount_point=mountpoint,
                        serial=serial,
                        vendor=vendor,
                    )
                )
            children = node.get("children") or []
            if children:
                walk(children, meta)

    walk(data.get("blockdevices", []), {})
    return devices


def _list_usb_macos() -> List[USBDevice]:
    devices: List[USBDevice] = []
    diskutil = shutil.which("diskutil")
    if not diskutil:
        return devices
    try:
        res = subprocess.run(
            [diskutil, "list", "-plist", "external"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if res.returncode != 0 or not res.stdout:
            return devices
        plist = plistlib.loads(res.stdout)
    except Exception:
        return devices

    for disk in plist.get("AllDisksAndPartitions", []):
        candidates = [disk] + list(disk.get("Partitions", []))
        for part in candidates:
            dev_id = part.get("DeviceIdentifier")
            mount = part.get("MountPoint")
            if not dev_id or not mount:
                continue
            try:
                info_res = subprocess.run(
                    [diskutil, "info", "-plist", dev_id],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                if info_res.returncode != 0 or not info_res.stdout:
                    continue
                info = plistlib.loads(info_res.stdout)
            except Exception:
                continue
            protocol = (info.get("BusProtocol") or "").upper()
            if "USB" not in protocol:
                continue
            model = (info.get("MediaName") or info.get("VolumeName") or "Unknown USB").strip()
            serial = (info.get("VolumeUUID") or info.get("DiskUUID") or dev_id).strip()
            devices.append(
                USBDevice(
                    device_id=f"MAC:{serial}",
                    model=model,
                    mount_point=mount,
                    serial=serial,
                )
            )
    return devices


def list_usb_devices() -> List[USBDevice]:
    """Enumerate all currently mounted USB mass-storage devices on this OS."""
    system = get_os_name()
    if system == "windows":
        return _list_usb_windows()
    if system == "linux":
        return _list_usb_linux()
    if system == "darwin":
        return _list_usb_macos()
    return []


def lock_workstation() -> bool:
    """Lock the OS workstation using native OS mechanisms.

    Returns True if a native lock command succeeded, False otherwise.
    """
    system = get_os_name()
    try:
        if system == "windows":
            return bool(ctypes.windll.user32.LockWorkStation())  # type: ignore[attr-defined]
        if system == "darwin":
            cg_session = "/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession"
            if os.path.exists(cg_session):
                res = subprocess.run([cg_session, "-suspend"], timeout=5, check=False)
                if res.returncode == 0:
                    return True
            res = subprocess.run(["pmset", "displaysleepnow"], timeout=5, check=False)
            return res.returncode == 0
        if system == "linux":
            commands = [
                ["loginctl", "lock-session"],
                ["xdg-screensaver", "lock"],
                ["gnome-screensaver-command", "-l"],
                ["dm-tool", "lock"],
            ]
            for cmd in commands:
                if shutil.which(cmd[0]):
                    res = subprocess.run(cmd, timeout=5, check=False)
                    if res.returncode == 0:
                        return True
    except Exception:
        return False
    return False


def hide_file_if_windows(path: str) -> None:
    """Mark the keyfile as hidden on Windows (no-op on POSIX where dotfile is hidden)."""
    if get_os_name() == "windows":
        try:
            FILE_ATTRIBUTE_HIDDEN = 0x02
            ctypes.windll.kernel32.SetFileAttributesW(path, FILE_ATTRIBUTE_HIDDEN)  # type: ignore[attr-defined]
        except Exception:
            pass
