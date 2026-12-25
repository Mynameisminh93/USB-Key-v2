"""Zero-Knowledge Encrypted Cloud Backup Sync (Private GitHub Gist or Google Drive sync file).

All backup data is encrypted client-side with Encrypt-then-MAC using the USB-Key master secret
BEFORE leaving the device, so the cloud provider never sees plaintext keys.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
import os
import urllib.request
from typing import Any, Dict, Tuple

from .crypto import decrypt_secret_blob, encrypt_secret_blob
from .storage import ConfigStore


class CloudBackupManager:
    """Creates, uploads, and restores zero-knowledge encrypted backup snapshots."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def create_encrypted_snapshot(self, backup_keys_dir: str) -> str:
        """Bundle all files in `backup_keys_dir` and encrypt them client-side."""
        files: Dict[str, str] = {}
        if os.path.isdir(backup_keys_dir):
            for name in sorted(os.listdir(backup_keys_dir)):
                full = os.path.join(backup_keys_dir, name)
                if os.path.isfile(full):
                    with open(full, "rb") as fh:
                        files[name] = base64.b64encode(fh.read()).decode("ascii")

        payload = json.dumps(
            {
                "version": 2,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "file_count": len(files),
                "files": files,
            }
        )
        return encrypt_secret_blob(self.store.master_secret, payload)

    def restore_encrypted_snapshot(self, encrypted_blob: str, dest_dir: str) -> int:
        """Verify MAC, decrypt a zero-knowledge backup snapshot, and restore files to `dest_dir`."""
        raw = decrypt_secret_blob(self.store.master_secret, encrypted_blob.strip())
        if raw is None:
            raise ValueError("Cloud backup integrity check failed (tampered or wrong master key).")
        data = json.loads(raw)
        files: Dict[str, str] = data.get("files", {})
        os.makedirs(dest_dir, exist_ok=True)
        for name, b64 in files.items():
            safe_name = os.path.basename(name)
            with open(os.path.join(dest_dir, safe_name), "wb") as fh:
                fh.write(base64.b64decode(b64.encode("ascii")))
        self.store.log_event("CLOUD_BACKUP_RESTORED", file_count=len(files))
        self.store.save()
        return len(files)

    def export_cloud_file(self, backup_keys_dir: str, output_path: str) -> str:
        """Export an encrypted `.usbkey_cloud` file (e.g. into a Google Drive sync folder)."""
        blob = self.create_encrypted_snapshot(backup_keys_dir)
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump({"format": "usbkey-zk-backup-v2", "ciphertext": blob}, fh, indent=2)
        self.store.log_event("CLOUD_BACKUP_EXPORTED", path=output_path)
        self.store.save()
        return output_path

    def upload_to_private_gist(self, backup_keys_dir: str, github_token: str) -> Tuple[str, str]:
        """Upload a zero-knowledge encrypted snapshot to a private GitHub Gist."""
        if not github_token.strip():
            raise ValueError("GitHub Personal Access Token (gist scope) is required.")
        blob = self.create_encrypted_snapshot(backup_keys_dir)
        body = json.dumps(
            {
                "description": "USB-Key v2.3 Zero-Knowledge Encrypted Backup",
                "public": False,
                "files": {
                    "usbkey_backup.enc.json": {
                        "content": json.dumps({"format": "usbkey-zk-backup-v2", "ciphertext": blob}, indent=2)
                    }
                },
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.github.com/gists",
            data=body,
            headers={
                "Authorization": f"Bearer {github_token.strip()}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "USB-Key-v2.3",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            result: Dict[str, Any] = json.loads(resp.read().decode("utf-8"))
        gist_id = str(result.get("id", ""))
        html_url = str(result.get("html_url", ""))
        self.store.log_event("CLOUD_BACKUP_GIST_UPLOADED", gist_id=gist_id)
        self.store.save()
        return gist_id, html_url
