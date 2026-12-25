"""Built-in Password Manager and Encrypted File Locker stored strictly inside USB `store_data/`."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import secrets
from typing import Any, Dict, List, Optional

from .crypto import _keystream, decrypt_secret_blob, encrypt_secret_blob


ENC_MAGIC = b"USBKENC2"


class PasswordVault:
    """Encrypted password manager stored strictly inside `<drive>/USBKeyStorage/store_data/passwords.vault.json`."""

    def __init__(self, store_data_dir: str, master_secret_hex: str) -> None:
        self.store_data_dir = store_data_dir
        self.master_secret_hex = master_secret_hex
        os.makedirs(self.store_data_dir, exist_ok=True)
        self.vault_path = os.path.join(self.store_data_dir, "passwords.vault.json")

    def _load_entries(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.exists(self.vault_path):
            return {}
        with open(self.vault_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        return raw.get("entries", {})

    def _save_entries(self, entries: Dict[str, Dict[str, Any]]) -> None:
        with open(self.vault_path, "w", encoding="utf-8") as fh:
            json.dump({"version": 2, "entries": entries}, fh, indent=2)

    def add_entry(self, site: str, username: str, password: str, notes: str = "") -> Dict[str, Any]:
        if not site.strip() or not password:
            raise ValueError("Site and password are required.")
        entries = self._load_entries()
        entry_id = secrets.token_hex(8)
        payload = json.dumps({"username": username, "password": password, "notes": notes})
        record = {
            "entry_id": entry_id,
            "site": site.strip(),
            "username": username.strip(),
            "encrypted_blob": encrypt_secret_blob(self.master_secret_hex, payload),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        entries[entry_id] = record
        self._save_entries(entries)
        return record

    def get_entry(self, entry_id: str) -> Optional[Dict[str, Any]]:
        entries = self._load_entries()
        rec = entries.get(entry_id)
        if not rec:
            return None
        pt = decrypt_secret_blob(self.master_secret_hex, rec["encrypted_blob"])
        if pt is None:
            return None
        decoded = json.loads(pt)
        return {
            "entry_id": entry_id,
            "site": rec["site"],
            "username": decoded["username"],
            "password": decoded["password"],
            "notes": decoded.get("notes", ""),
            "updated_at": rec["updated_at"],
        }

    def delete_entry(self, entry_id: str) -> bool:
        entries = self._load_entries()
        if entry_id in entries:
            del entries[entry_id]
            self._save_entries(entries)
            return True
        return False

    def list_entries(self) -> List[Dict[str, Any]]:
        return list(self._load_entries().values())


class FileLocker:
    """Encrypts and decrypts arbitrary files into `<drive>/USBKeyStorage/store_data/locker/` using Encrypt-then-MAC."""

    def __init__(self, store_data_dir: str, master_secret_hex: str) -> None:
        self.locker_dir = os.path.join(store_data_dir, "locker")
        self.master_secret_hex = master_secret_hex
        os.makedirs(self.locker_dir, exist_ok=True)

    def encrypt_file(self, source_path: str, output_name: Optional[str] = None) -> str:
        """Encrypt `source_path` and save as `<name>.usbkey_enc` inside the USB locker folder."""
        if not os.path.isfile(source_path):
            raise FileNotFoundError(f"File not found: {source_path}")
        with open(source_path, "rb") as fh:
            plaintext = fh.read()

        master = bytes.fromhex(self.master_secret_hex)
        enc_key = hmac.new(master, b"usbkey-file-enc", hashlib.sha256).digest()
        mac_key = hmac.new(master, b"usbkey-file-mac", hashlib.sha256).digest()
        nonce = secrets.token_bytes(16)
        ks = _keystream(enc_key, nonce, len(plaintext))
        ct = bytes(a ^ b for a, b in zip(plaintext, ks))
        tag = hmac.new(mac_key, ENC_MAGIC + nonce + ct, hashlib.sha256).digest()

        base_name = output_name or (os.path.basename(source_path) + ".usbkey_enc")
        out_path = os.path.join(self.locker_dir, base_name)
        with open(out_path, "wb") as fh:
            fh.write(ENC_MAGIC + nonce + tag + ct)
        return out_path

    def decrypt_file(self, encrypted_path: str, output_path: str) -> str:
        """Verify MAC and decrypt a `.usbkey_enc` file to `output_path`."""
        with open(encrypted_path, "rb") as fh:
            raw = fh.read()
        header_len = len(ENC_MAGIC) + 16 + 32
        if len(raw) < header_len or raw[: len(ENC_MAGIC)] != ENC_MAGIC:
            raise ValueError("Invalid encrypted file format.")

        offset = len(ENC_MAGIC)
        nonce = raw[offset : offset + 16]
        tag = raw[offset + 16 : offset + 48]
        ct = raw[offset + 48 :]

        master = bytes.fromhex(self.master_secret_hex)
        enc_key = hmac.new(master, b"usbkey-file-enc", hashlib.sha256).digest()
        mac_key = hmac.new(master, b"usbkey-file-mac", hashlib.sha256).digest()
        expected_tag = hmac.new(mac_key, ENC_MAGIC + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Encrypted file integrity check failed (tampered or wrong key).")

        ks = _keystream(enc_key, nonce, len(ct))
        pt = bytes(a ^ b for a, b in zip(ct, ks))
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "wb") as fh:
            fh.write(pt)
        return output_path
