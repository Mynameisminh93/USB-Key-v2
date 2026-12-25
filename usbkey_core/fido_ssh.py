"""FIDO2 / WebAuthn Passkey metadata and SSH Key Agent integration for USB-Key v2.

Features:
- Generates Ed25519 SSH keys stored on the USB key (or encrypted vault), loads into ssh-agent
  on unlock, and clears ssh-agent immediately on USB unplug / lock / attack.
- Manages FIDO2 / WebAuthn passkey credentials bound to the hardware USB key with
  monotonic signature counters and HMAC-SHA256 challenge signing.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import os
import secrets
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from .crypto import decrypt_secret_blob, encrypt_secret_blob
from .storage import ConfigStore


class SSHKeyAgentBridge:
    """Manages Ed25519 SSH keys bound to USB-Key and loads/clears them via ssh-agent."""

    @staticmethod
    def generate_ed25519_keypair(output_dir: str, key_name: str = "id_ed25519_usbkey", comment: str = "usb-key-v2") -> Tuple[str, str]:
        """Generate an Ed25519 SSH keypair inside output_dir using ssh-keygen."""
        ssh_keygen = shutil.which("ssh-keygen")
        if not ssh_keygen:
            raise FileNotFoundError("ssh-keygen is not installed on this system.")
        os.makedirs(output_dir, exist_ok=True)
        priv_path = os.path.join(output_dir, key_name)
        pub_path = f"{priv_path}.pub"
        if os.path.exists(priv_path):
            os.remove(priv_path)
        if os.path.exists(pub_path):
            os.remove(pub_path)
        res = subprocess.run(
            [ssh_keygen, "-t", "ed25519", "-N", "", "-C", comment, "-f", priv_path],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"ssh-keygen failed: {res.stderr or res.stdout}")
        if os.name != "nt":
            os.chmod(priv_path, 0o600)
        return priv_path, pub_path

    @staticmethod
    def load_into_ssh_agent(private_key_path: str, lifetime_seconds: int = 3600) -> bool:
        ssh_add = shutil.which("ssh-add")
        if not ssh_add or not os.path.exists(private_key_path):
            return False
        res = subprocess.run(
            [ssh_add, "-t", str(lifetime_seconds), private_key_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return res.returncode == 0

    @staticmethod
    def clear_ssh_agent() -> bool:
        """Remove all loaded identities from ssh-agent on lock / unplug / attack."""
        ssh_add = shutil.which("ssh-add")
        if not ssh_add:
            return False
        res = subprocess.run([ssh_add, "-D"], capture_output=True, text=True, timeout=10, check=False)
        return res.returncode == 0


class PasskeyManager:
    """Hardware-bound FIDO2/WebAuthn-style passkey registry with monotonic sign counters."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def register_passkey(self, rp_id: str, username: str, device_id: str) -> Dict[str, Any]:
        """Create a new passkey credential bound to a registered USB device."""
        if self.store.is_revoked(device_id):
            raise PermissionError("Cannot register passkey on a revoked USB device.")
        cred_id = base64.urlsafe_b64encode(secrets.token_bytes(24)).rstrip(b"=").decode("ascii")
        priv_secret = secrets.token_hex(32)
        encrypted_secret = encrypt_secret_blob(self.store.master_secret, priv_secret)
        record = {
            "credential_id": cred_id,
            "rp_id": rp_id.strip().lower(),
            "username": username.strip(),
            "device_id": device_id,
            "sign_count": 0,
            "encrypted_secret": encrypted_secret,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self.store.data.setdefault("passkeys", {})[cred_id] = record
        self.store.log_event("PASSKEY_REGISTERED", rp_id=record["rp_id"], device_id=device_id)
        self.store.save()
        return record

    def sign_challenge(self, credential_id: str, challenge: str, device_id: str) -> Dict[str, Any]:
        """Sign a WebAuthn-style challenge and increment the monotonic signature counter."""
        record = self.store.data.get("passkeys", {}).get(credential_id)
        if not record:
            raise KeyError(f"Passkey '{credential_id}' not found.")
        if record["device_id"] != device_id or self.store.is_revoked(device_id):
            raise PermissionError("Passkey does not belong to this active USB device.")

        priv_secret = decrypt_secret_blob(self.store.master_secret, record["encrypted_secret"])
        if not priv_secret:
            raise RuntimeError("Passkey secret integrity check failed.")

        record["sign_count"] = int(record.get("sign_count", 0)) + 1
        msg = f"{record['rp_id']}|{credential_id}|{record['sign_count']}|{challenge}".encode("utf-8")
        signature = hmac.new(bytes.fromhex(priv_secret), msg, hashlib.sha256).hexdigest()
        self.store.save()
        return {
            "credential_id": credential_id,
            "rp_id": record["rp_id"],
            "sign_count": record["sign_count"],
            "signature": signature,
        }

    def list_passkeys(self) -> List[Dict[str, Any]]:
        return list(self.store.data.get("passkeys", {}).values())
