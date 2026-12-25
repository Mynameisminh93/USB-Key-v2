"""Auto-Encrypt & Auto-Decrypt Selected PC Folders bound to the USB-Key."""

from __future__ import annotations

import os
from typing import List, Tuple

from .panic_wipe import secure_shred_file
from .vault_locker import FileLocker

LOCKED_EXT = ".usbkey_enc"


class FolderGuard:
    """Encrypts plaintext files inside watched host folders on lock/unplug and decrypts them on unlock."""

    def __init__(self, master_secret_hex: str) -> None:
        self.master_secret_hex = master_secret_hex

    def lock_folder(self, folder_path: str) -> Tuple[int, List[str]]:
        """Encrypt all non-encrypted files in `folder_path` and securely shred plaintext originals."""
        if not os.path.isdir(folder_path):
            raise FileNotFoundError(f"Folder not found: {folder_path}")

        locker = FileLocker(folder_path, self.master_secret_hex)
        # Store encrypted files directly in-place inside `folder_path`
        locker.locker_dir = folder_path

        encrypted_files: List[str] = []
        for entry in sorted(os.listdir(folder_path)):
            full = os.path.join(folder_path, entry)
            if not os.path.isfile(full) or entry.endswith(LOCKED_EXT):
                continue
            out = locker.encrypt_file(full, output_name=entry + LOCKED_EXT)
            secure_shred_file(full, passes=1)
            encrypted_files.append(out)
        return len(encrypted_files), encrypted_files

    def unlock_folder(self, folder_path: str) -> Tuple[int, List[str]]:
        """Decrypt all `.usbkey_enc` files in `folder_path` back to plaintext and remove ciphertext."""
        if not os.path.isdir(folder_path):
            raise FileNotFoundError(f"Folder not found: {folder_path}")

        locker = FileLocker(folder_path, self.master_secret_hex)
        locker.locker_dir = folder_path

        restored_files: List[str] = []
        for entry in sorted(os.listdir(folder_path)):
            full = os.path.join(folder_path, entry)
            if not os.path.isfile(full) or not entry.endswith(LOCKED_EXT):
                continue
            dest = os.path.join(folder_path, entry[: -len(LOCKED_EXT)])
            locker.decrypt_file(full, dest)
            os.remove(full)
            restored_files.append(dest)
        return len(restored_files), restored_files
