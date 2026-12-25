"""Persistent local configuration, multi-device registry (up to 10), and blocklist."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import platform
import tempfile
from typing import Any, Dict, List, Optional

from . import MAX_DEVICES
from .crypto import generate_random_secret


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_portable_mode() -> bool:
    return os.environ.get("USBKEY_PORTABLE", "").strip().lower() in ("1", "true", "yes")


def get_config_dir(portable_dir: Optional[str] = None) -> str:
    if portable_dir:
        return os.path.join(portable_dir, "USBKeyStorage", ".portable_config")
    override = os.environ.get("USBKEY_CONFIG_DIR")
    if override:
        return override
    if is_portable_mode():
        # Store config next to the executable/script on the USB drive — zero host PC files
        return os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".portable_config")
    system = platform.system().lower()
    if system == "windows":
        base = os.getenv("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "USB-Key")
    if system == "darwin":
        return os.path.expanduser("~/Library/Application Support/USB-Key")
    xdg = os.getenv("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(xdg, "usb-key")


def get_config_path(config_dir: Optional[str] = None) -> str:
    directory = config_dir or get_config_dir()
    return os.path.join(directory, "config.json")


class ConfigStore:
    """Manages local or portable USB-Key configuration, up to 10 devices, quorum, blocklist, and audit log."""

    def __init__(self, config_dir: Optional[str] = None, portable_drive: Optional[str] = None) -> None:
        self.portable_mode = bool(portable_drive) or is_portable_mode()
        self.config_dir = config_dir or get_config_dir(portable_dir=portable_drive)
        self.config_path = get_config_path(self.config_dir)
        self.data: Dict[str, Any] = self._load_or_init()

    def _default_state(self) -> Dict[str, Any]:
        return {
            "version": 2,
            "master_secret": generate_random_secret(32),
            "pin": None,
            "biometrics_enabled": False,
            "language": "en",
            "max_devices": MAX_DEVICES,
            "quorum_required": 1,   # M-of-N quorum (1 = single key, 2+ = multi-key quorum)
            "max_failed_attempts": 5,
            "devices": {},          # device_id -> device metadata dict
            "revoked_devices": {},  # device_id -> revocation record dict
            "external_keys": {},    # key_id -> encrypted external key metadata
            "drive_storage": {},    # device_id -> odd/even allocation & sealed 256-char VeraCrypt password
            "security_log": [],
        }

    def _load_or_init(self) -> Dict[str, Any]:
        if os.path.exists(self.config_path):
            with open(self.config_path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            defaults = self._default_state()
            for k, v in defaults.items():
                loaded.setdefault(k, v)
            return loaded
        state = self._default_state()
        self._save_dict(state)
        return state

    def _save_dict(self, payload: Dict[str, Any]) -> None:
        os.makedirs(self.config_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=self.config_dir, prefix=".config_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.config_path)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    def save(self) -> None:
        self._save_dict(self.data)

    @property
    def master_secret(self) -> str:
        return self.data["master_secret"]

    @property
    def max_devices(self) -> int:
        return int(self.data.get("max_devices", MAX_DEVICES))

    @property
    def quorum_required(self) -> int:
        return max(1, min(self.max_devices, int(self.data.get("quorum_required", 1))))

    def set_quorum_required(self, required: int) -> int:
        if required < 1 or required > self.max_devices:
            raise ValueError(f"Quorum must be between 1 and {self.max_devices}.")
        self.data["quorum_required"] = int(required)
        self.log_event("QUORUM_UPDATED", quorum_required=int(required))
        self.save()
        return int(required)

    def active_devices(self) -> Dict[str, Dict[str, Any]]:
        return self.data["devices"]

    def revoked_devices(self) -> Dict[str, Dict[str, Any]]:
        return self.data["revoked_devices"]

    def is_revoked(self, device_id: str) -> bool:
        return device_id in self.data["revoked_devices"]

    def is_registered(self, device_id: str) -> bool:
        return device_id in self.data["devices"]

    def device_count(self) -> int:
        return len(self.data["devices"])

    def add_device(
        self,
        device_id: str,
        model: str,
        hmac_digest: str,
        label: str = "",
        auth_methods: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        if self.is_revoked(device_id):
            raise PermissionError(f"Device '{device_id}' is permanently revoked due to a security event.")
        if device_id not in self.data["devices"] and self.device_count() >= self.max_devices:
            raise ValueError(f"Maximum limit of {self.max_devices} authorized USB devices reached.")

        record = {
            "device_id": device_id,
            "model": model,
            "label": label or model,
            "hmac_digest": hmac_digest,
            "auth_methods": list(auth_methods or ["pin"]),
            "added_at": utc_now_iso(),
            "last_seen": utc_now_iso(),
        }
        self.data["devices"][device_id] = record
        self.log_event("DEVICE_ENROLLED", device_id=device_id, model=model)
        self.save()
        return record

    def remove_device(self, device_id: str) -> bool:
        removed = self.data["devices"].pop(device_id, None)
        if removed is not None:
            self.log_event("DEVICE_REMOVED", device_id=device_id, model=removed.get("model", ""))
            self.save()
            return True
        return False

    def revoke_device(self, device_id: str, model: str, reason: str) -> Dict[str, Any]:
        """Automatically remove a device and add it to the permanent blocklist."""
        removed = self.data["devices"].pop(device_id, None)
        resolved_model = model or (removed.get("model") if removed else "Unknown")
        record = {
            "device_id": device_id,
            "model": resolved_model,
            "reason": reason,
            "revoked_at": utc_now_iso(),
        }
        self.data["revoked_devices"][device_id] = record
        self.log_event("ATTACK_DEVICE_REVOKED", device_id=device_id, model=resolved_model, reason=reason)
        self.save()
        return record

    def unrevoke_device(self, device_id: str) -> bool:
        """Admin-only action to clear a device from the blocklist."""
        removed = self.data["revoked_devices"].pop(device_id, None)
        if removed is not None:
            self.log_event("DEVICE_UNREVOKED", device_id=device_id)
            self.save()
            return True
        return False

    def touch_device(self, device_id: str) -> None:
        if device_id in self.data["devices"]:
            self.data["devices"][device_id]["last_seen"] = utc_now_iso()
            self.save()

    def set_pin_record(self, pin_record: Dict[str, Any]) -> None:
        self.data["pin"] = pin_record
        self.log_event("PIN_UPDATED")
        self.save()

    def set_biometrics_enabled(self, enabled: bool) -> None:
        self.data["biometrics_enabled"] = bool(enabled)
        self.log_event("BIOMETRICS_UPDATED", enabled=bool(enabled))
        self.save()

    def add_external_key(
        self,
        key_id: str,
        provider: str,
        account_label: str,
        encrypted_secret: str,
        device_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        record = {
            "key_id": key_id,
            "provider": provider,
            "account_label": account_label,
            "encrypted_secret": encrypted_secret,
            "device_id": device_id,
            "added_at": utc_now_iso(),
        }
        self.data["external_keys"][key_id] = record
        self.log_event("EXTERNAL_KEY_ADDED", provider=provider, key_id=key_id, device_id=device_id or "")
        self.save()
        return record

    def set_drive_storage(
        self,
        device_id: str,
        allocation_dict: Dict[str, Any],
        sealed_veracrypt_password: str,
        volume_paths: Dict[str, str],
        hello_registered: bool = False,
    ) -> Dict[str, Any]:
        record = {
            "device_id": device_id,
            "allocation": allocation_dict,
            "sealed_veracrypt_password": sealed_veracrypt_password,
            "volume_paths": volume_paths,
            "hello_registered": bool(hello_registered),
            "configured_at": utc_now_iso(),
        }
        self.data.setdefault("drive_storage", {})[device_id] = record
        self.log_event(
            "DRIVE_STORAGE_CONFIGURED",
            device_id=device_id,
            total_gb=allocation_dict.get("total_gb"),
            parity=allocation_dict.get("parity"),
            hello_registered=bool(hello_registered),
        )
        self.save()
        return record

    def log_event(self, event_type: str, **details: Any) -> None:
        entry = {"timestamp": utc_now_iso(), "event": event_type, **details}
        log = self.data.setdefault("security_log", [])
        log.append(entry)
        # Keep the last 200 security events
        if len(log) > 200:
            self.data["security_log"] = log[-200:]
