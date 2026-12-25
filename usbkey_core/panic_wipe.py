"""Self-Destruct / Secure Panic Wipe Mode for USB-Key v2.3.

Securely shreds sensitive keyfiles and vault files (random-pass + zero-pass + fsync + unlink)
when triggered by a dedicated Wipe PIN or after exceeding a configured attack threshold.
"""

from __future__ import annotations

import os
from typing import List

from .crypto import hash_pin, verify_pin
from .platform_usb import KEYFILE_NAME
from .storage import ConfigStore


def secure_shred_file(path: str, passes: int = 2) -> bool:
    """Overwrite a file with random bytes and zeros, flush to disk, and delete it."""
    if not os.path.isfile(path):
        return False
    size = os.path.getsize(path)
    try:
        with open(path, "r+b") as fh:
            for p in range(max(1, passes)):
                fh.seek(0)
                if size > 0:
                    data = os.urandom(size) if p == 0 else (b"\x00" * size)
                    fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
    except OSError:
        # On Windows hidden files, fall back to unlinking if r+b is blocked
        pass
    try:
        os.remove(path)
        return True
    except OSError:
        return False


class PanicWipeManager:
    """Manages Wipe PIN and automatic self-destruct thresholds on repeated attacks."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def set_wipe_pin(self, pin: str) -> None:
        self.store.data["wipe_pin"] = hash_pin(pin)
        self.store.log_event("WIPE_PIN_UPDATED")
        self.store.save()

    def is_wipe_pin(self, pin: str) -> bool:
        rec = self.store.data.get("wipe_pin")
        if not rec:
            return False
        return verify_pin(pin, rec)

    def set_attack_wipe_threshold(self, threshold: int) -> None:
        """Set how many consecutive attacks trigger auto-wipe (0 = disabled, Wipe PIN only)."""
        self.store.data["attack_wipe_threshold"] = max(0, int(threshold))
        self.store.save()

    def record_attack_and_check_wipe(self) -> bool:
        threshold = int(self.store.data.get("attack_wipe_threshold", 0))
        if threshold <= 0:
            return False
        count = int(self.store.data.get("consecutive_attacks", 0)) + 1
        self.store.data["consecutive_attacks"] = count
        self.store.save()
        return count >= threshold

    def execute_panic_wipe(self, usb_mount_path: str, reason: str = "panic_wipe") -> List[str]:
        """Securely shred keyfile and sensitive vaults inside `usb_mount_path`."""
        shredded: List[str] = []
        candidates = [
            os.path.join(usb_mount_path, KEYFILE_NAME),
            os.path.join(usb_mount_path, "USBKeyStorage", "store_data", "passwords.vault.json"),
            os.path.join(usb_mount_path, "USBKeyStorage", "store_data", "seeds_notes.vault.json"),
        ]
        # Also shred any files inside keys/ and locker/
        for sub in ("keys", os.path.join("store_data", "locker")):
            folder = os.path.join(usb_mount_path, "USBKeyStorage", sub)
            if os.path.isdir(folder):
                for name in os.listdir(folder):
                    full = os.path.join(folder, name)
                    if os.path.isfile(full):
                        candidates.append(full)

        for path in candidates:
            if secure_shred_file(path):
                shredded.append(path)

        self.store.data["consecutive_attacks"] = 0
        self.store.log_event("PANIC_WIPE_EXECUTED", reason=reason, shredded_count=len(shredded))
        self.store.save()
        return shredded
