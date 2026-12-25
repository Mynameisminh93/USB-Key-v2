"""Emergency Backup & Recovery Key System for USB-Key v2.

Features:
- Syncs encrypted key files from `keys/` to `backup_keys/` on even-GB drives with SHA-256 manifest
- Generates a high-entropy 32-byte Master Recovery Code (formatted in 8 groups of 8 hex chars)
- Stores salted scrypt hash of the recovery code locally for emergency unlock if all 10 USB keys are lost
- Exports a printable HTML emergency recovery sheet
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html
import json
import os
import secrets
import shutil
from typing import Dict, List, Tuple

from .crypto import hash_pin, verify_pin
from .storage import ConfigStore


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_recovery_code() -> str:
    """Generate a 64-hex-character (256-bit) emergency recovery code grouped for readability."""
    raw = secrets.token_hex(32).upper()
    return "-".join(raw[i : i + 8] for i in range(0, len(raw), 8))


class RecoveryManager:
    """Handles emergency recovery codes, printable recovery sheets, and keys -> backup_keys sync."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def create_recovery_code(self) -> str:
        """Generate and store a salted scrypt hash of a new Master Recovery Code."""
        code = generate_recovery_code()
        normalized = code.replace("-", "").strip().upper()
        self.store.data["recovery_code_hash"] = hash_pin(normalized)
        self.store.log_event("RECOVERY_CODE_GENERATED")
        self.store.save()
        return code

    def verify_recovery_code(self, code: str) -> bool:
        """Verify an emergency recovery code in constant time."""
        record = self.store.data.get("recovery_code_hash")
        if not record:
            return False
        normalized = code.replace("-", "").strip().upper()
        ok = verify_pin(normalized, record)
        self.store.log_event("RECOVERY_CODE_ATTEMPT", success=ok)
        self.store.save()
        return ok

    def sync_keys_to_backup(self, drive_root: str) -> Tuple[int, str]:
        """Mirror all files from `<drive_root>/USBKeyStorage/keys` to `backup_keys` with SHA-256 manifest."""
        storage_root = os.path.join(drive_root, "USBKeyStorage")
        keys_dir = os.path.join(storage_root, "keys")
        backup_dir = os.path.join(storage_root, "backup_keys")
        if not os.path.isdir(keys_dir):
            raise FileNotFoundError(f"Keys directory not found: {keys_dir} (even-GB drive layout required).")
        os.makedirs(backup_dir, exist_ok=True)

        manifest: Dict[str, str] = {}
        copied = 0
        for entry in sorted(os.listdir(keys_dir)):
            src = os.path.join(keys_dir, entry)
            if not os.path.isfile(src):
                continue
            dst = os.path.join(backup_dir, entry)
            shutil.copy2(src, dst)
            manifest[entry] = _sha256_file(dst)
            copied += 1

        manifest_path = os.path.join(backup_dir, "backup_manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "synced_at": datetime.now(timezone.utc).isoformat(),
                    "file_count": copied,
                    "sha256": manifest,
                },
                fh,
                indent=2,
            )
        self.store.log_event("BACKUP_KEYS_SYNCED", count=copied, drive_root=drive_root)
        self.store.save()
        return copied, manifest_path

    def export_recovery_sheet(self, recovery_code: str, output_html_path: str) -> str:
        """Export a self-contained printable HTML emergency recovery sheet."""
        devices: List[dict] = list(self.store.active_devices().values())
        rows = "".join(
            f"<tr><td>{html.escape(d.get('label', ''))}</td>"
            f"<td><code>{html.escape(d.get('device_id', ''))}</code></td>"
            f"<td>{html.escape(d.get('model', ''))}</td></tr>"
            for d in devices
        ) or "<tr><td colspan='3'>No USB devices enrolled yet.</td></tr>"

        doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>USB-Key v2 Emergency Recovery Sheet</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 760px; margin: 40px auto; color: #111; }}
  .box {{ border: 2px solid #222; border-radius: 8px; padding: 20px; background: #f8f9fa; }}
  .code {{ font-family: monospace; font-size: 16px; font-weight: bold; letter-spacing: 1px; word-break: break-all; background: #fff; padding: 14px; border: 1px dashed #444; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; }}
  th, td {{ border: 1px solid #ccc; padding: 8px; text-align: left; font-size: 13px; }}
  th {{ background: #eee; }}
  .warn {{ color: #b00020; font-weight: bold; }}
</style>
</head>
<body>
  <h1>USB-Key v2 — Emergency Recovery Sheet</h1>
  <p class="warn">Store this printed sheet in a physical safe. Anyone with this recovery code can unlock your USB-Key configuration.</p>
  <div class="box">
    <h2>Master Recovery Code (256-bit)</h2>
    <div class="code">{html.escape(recovery_code)}</div>
    <p><small>Generated: {datetime.now(timezone.utc).isoformat()}</small></p>
  </div>
  <h2>Enrolled USB Devices ({len(devices)}/10)</h2>
  <table>
    <thead><tr><th>Label</th><th>Device ID</th><th>Model</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</body>
</html>
"""
        os.makedirs(os.path.dirname(os.path.abspath(output_html_path)), exist_ok=True)
        with open(output_html_path, "w", encoding="utf-8") as fh:
            fh.write(doc)
        return output_html_path
