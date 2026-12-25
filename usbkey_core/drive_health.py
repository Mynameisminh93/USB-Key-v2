"""USB Drive Health & Integrity Monitor for USB-Key v2.3.

Checks:
- Free / used / total disk space vs. expected odd/even GB allocation
- Non-destructive write -> fsync -> read-back SHA-256 probe to detect bad blocks or counterfeit flash
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import os
import shutil
from typing import Dict, List, Optional

from .drive_storage import DriveAllocation


@dataclass
class HealthReport:
    drive_path: str
    status: str  # "OK", "WARNING", "CRITICAL"
    total_gb: float
    free_gb: float
    used_percent: float
    write_read_verified: bool
    warnings: List[str]

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def inspect_drive_health(
    drive_path: str,
    expected_allocation: Optional[DriveAllocation] = None,
    probe_bytes: int = 256 * 1024,
) -> HealthReport:
    """Inspect disk space, layout fit, and read/write integrity of a USB drive."""
    if not os.path.isdir(drive_path):
        return HealthReport(
            drive_path=drive_path,
            status="CRITICAL",
            total_gb=0.0,
            free_gb=0.0,
            used_percent=100.0,
            write_read_verified=False,
            warnings=[f"Drive path '{drive_path}' is not mounted or inaccessible."],
        )

    usage = shutil.disk_usage(drive_path)
    total_gb = usage.total / (1024 ** 3)
    free_gb = usage.free / (1024 ** 3)
    used_pct = (usage.used / usage.total * 100.0) if usage.total > 0 else 100.0
    warnings: List[str] = []

    if used_pct >= 90.0:
        warnings.append(f"Drive is {used_pct:.1f}% full; low free space may corrupt VeraCrypt containers.")

    if expected_allocation is not None:
        # Allow 10% filesystem overhead margin when comparing reported total GB vs nominal GB
        if total_gb < expected_allocation.total_gb * 0.85:
            warnings.append(
                f"Reported capacity ({total_gb:.2f} GB) is much lower than configured {expected_allocation.total_gb} GB "
                "(possible counterfeit or misconfigured drive)."
            )

    # Non-destructive write/read SHA-256 integrity probe
    probe_path = os.path.join(drive_path, ".usbkey_health_probe.tmp")
    verified = False
    try:
        payload = os.urandom(probe_bytes)
        expected_hash = hashlib.sha256(payload).hexdigest()
        with open(probe_path, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        with open(probe_path, "rb") as fh:
            read_back = fh.read()
        actual_hash = hashlib.sha256(read_back).hexdigest()
        verified = actual_hash == expected_hash
        if not verified:
            warnings.append("Write/read checksum mismatch! Flash memory may be failing or counterfeit.")
    except OSError as exc:
        warnings.append(f"Write/read probe failed: {exc}")
    finally:
        if os.path.exists(probe_path):
            try:
                os.remove(probe_path)
            except OSError:
                pass

    if not verified:
        status = "CRITICAL"
    elif warnings:
        status = "WARNING"
    else:
        status = "OK"

    return HealthReport(
        drive_path=drive_path,
        status=status,
        total_gb=round(total_gb, 2),
        free_gb=round(free_gb, 2),
        used_percent=round(used_pct, 1),
        write_read_verified=verified,
        warnings=warnings,
    )
