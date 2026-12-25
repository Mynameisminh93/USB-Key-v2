"""Scheduled Automatic Backups & Key Rotation Reminder for USB-Key v2.6."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from typing import Dict, Optional, Tuple

from .cloud_backup import CloudBackupManager
from .recovery import RecoveryManager
from .storage import ConfigStore


class BackupAndRotationScheduler:
    """Tracks automatic backup cadence (daily/weekly/hours) and 256-char key rotation age."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def configure(
        self,
        backup_interval_hours: int = 24,
        key_rotation_days: int = 90,
        cloud_export_path: str = "",
    ) -> Dict[str, object]:
        now = datetime.now(timezone.utc).isoformat()
        cfg = {
            "backup_interval_hours": max(1, int(backup_interval_hours)),
            "key_rotation_days": max(7, int(key_rotation_days)),
            "cloud_export_path": cloud_export_path.strip(),
            "last_backup_at": self.store.data.get("scheduler", {}).get("last_backup_at"),
            "last_key_rotation_at": self.store.data.get("scheduler", {}).get("last_key_rotation_at", now),
        }
        self.store.data["scheduler"] = cfg
        self.store.log_event("SCHEDULER_CONFIGURED", interval_hours=cfg["backup_interval_hours"], rotation_days=cfg["key_rotation_days"])
        self.store.save()
        return cfg

    def is_backup_due(self, now: Optional[datetime] = None) -> bool:
        cfg = self.store.data.get("scheduler")
        if not cfg:
            return False
        last_str = cfg.get("last_backup_at")
        if not last_str:
            return True
        current = now or datetime.now(timezone.utc)
        last_dt = datetime.fromisoformat(last_str)
        return current >= last_dt + timedelta(hours=int(cfg.get("backup_interval_hours", 24)))

    def is_key_rotation_due(self, now: Optional[datetime] = None) -> Tuple[bool, int]:
        """Return (is_due, days_since_rotation)."""
        cfg = self.store.data.get("scheduler")
        if not cfg or not cfg.get("last_key_rotation_at"):
            return False, 0
        current = now or datetime.now(timezone.utc)
        last_dt = datetime.fromisoformat(cfg["last_key_rotation_at"])
        elapsed_days = max(0, (current - last_dt).days)
        return elapsed_days >= int(cfg.get("key_rotation_days", 90)), elapsed_days

    def mark_keys_rotated(self, now: Optional[datetime] = None) -> None:
        cfg = self.store.data.setdefault("scheduler", {"backup_interval_hours": 24, "key_rotation_days": 90})
        cfg["last_key_rotation_at"] = (now or datetime.now(timezone.utc)).isoformat()
        self.store.log_event("KEYS_ROTATED")
        self.store.save()

    def run_due_backup(self, usb_drive_root: str, now: Optional[datetime] = None) -> Tuple[bool, str]:
        """Run `keys -> backup_keys` sync (and optional encrypted cloud export) if backup is due."""
        if not self.is_backup_due(now=now):
            return False, "Backup not due yet."

        rec = RecoveryManager(self.store)
        copied, _manifest = rec.sync_keys_to_backup(usb_drive_root)
        cfg = self.store.data.setdefault("scheduler", {})
        cloud_out = cfg.get("cloud_export_path", "")
        if cloud_out:
            backup_dir = os.path.join(usb_drive_root, "USBKeyStorage", "backup_keys")
            CloudBackupManager(self.store).export_cloud_file(backup_dir, cloud_out)

        cfg["last_backup_at"] = (now or datetime.now(timezone.utc)).isoformat()
        self.store.save()
        return True, f"Scheduled backup completed ({copied} file(s) synced)."
