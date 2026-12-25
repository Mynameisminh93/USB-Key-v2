"""Encrypted USB-to-USB Backup Cloning with hardware-rebound keyfiles and SHA-256 verification."""

from __future__ import annotations

import hashlib
import os
import shutil
from typing import Dict, List, Tuple

from .crypto import build_keyfile_payload, compute_device_hmac, generate_random_secret
from .platform_usb import USBDevice, hide_file_if_windows
from .storage import ConfigStore


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class USBCloner:
    """Clones USBKeyStorage from a primary USB drive to a spare backup USB drive safely."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def clone_to_backup_usb(
        self,
        source_usb: USBDevice,
        target_usb: USBDevice,
        label: str = "Backup USB Key",
    ) -> Tuple[int, Dict[str, str]]:
        """Mirror `USBKeyStorage/` and bind a fresh hardware-specific keyfile to `target_usb`."""
        if source_usb.device_id == target_usb.device_id:
            raise ValueError("Source and target USB devices must be different.")
        if self.store.is_revoked(target_usb.device_id):
            raise PermissionError("Cannot clone onto a revoked USB device.")

        src_storage = os.path.join(source_usb.mount_point, "USBKeyStorage")
        dst_storage = os.path.join(target_usb.mount_point, "USBKeyStorage")
        if not os.path.isdir(src_storage):
            raise FileNotFoundError(f"Source USB storage not found: {src_storage}")

        checksums: Dict[str, str] = {}
        copied = 0
        for root, _dirs, files in os.walk(src_storage):
            rel_root = os.path.relpath(root, src_storage)
            out_root = dst_storage if rel_root == "." else os.path.join(dst_storage, rel_root)
            os.makedirs(out_root, exist_ok=True)
            for name in files:
                src_f = os.path.join(root, name)
                dst_f = os.path.join(out_root, name)
                shutil.copy2(src_f, dst_f)
                s_hash = _sha256(src_f)
                d_hash = _sha256(dst_f)
                if s_hash != d_hash:
                    raise IOError(f"Checksum mismatch while cloning {name}!")
                rel_path = os.path.relpath(dst_f, dst_storage)
                checksums[rel_path] = d_hash
                copied += 1

        # Generate a fresh 256-bit keyfile rebound to target_usb's hardware ID so it is never flagged as spoofed
        secret_hex = generate_random_secret(32)
        hmac_digest = compute_device_hmac(
            self.store.master_secret,
            target_usb.device_id,
            target_usb.model,
            secret_hex,
        )
        payload = build_keyfile_payload(target_usb.device_id, target_usb.model, secret_hex)
        if os.path.exists(target_usb.keyfile_path):
            os.remove(target_usb.keyfile_path)
        with open(target_usb.keyfile_path, "w", encoding="utf-8") as fh:
            fh.write(payload)
        hide_file_if_windows(target_usb.keyfile_path)

        self.store.add_device(
            device_id=target_usb.device_id,
            model=target_usb.model,
            hmac_digest=hmac_digest,
            label=label,
        )
        self.store.log_event(
            "USB_CLONED_TO_BACKUP",
            source=source_usb.device_id,
            target=target_usb.device_id,
            files_copied=copied,
        )
        self.store.save()
        return copied, checksums
