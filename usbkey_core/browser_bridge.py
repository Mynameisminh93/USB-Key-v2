"""Chrome / Edge / Firefox Native Messaging host for USB-Key v2.3 Browser Extension.

Protocol: 4-byte little-endian unsigned length prefix + UTF-8 JSON message over stdin/stdout.
Supports: ping, list_credentials, get_credential, get_totp.
"""

from __future__ import annotations

import json
import os
import platform
import struct
import sys
from typing import Any, BinaryIO, Dict, Optional

from . import __version__
from .auth_providers import ExternalKeyVault, generate_totp_code
from .storage import ConfigStore
from .vault_locker import PasswordVault

NATIVE_HOST_NAME = "com.usbkey.native_bridge"


def encode_native_message(payload: Dict[str, Any]) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    return struct.pack("<I", len(body)) + body


def read_native_message(stream: BinaryIO) -> Optional[Dict[str, Any]]:
    raw_len = stream.read(4)
    if not raw_len or len(raw_len) < 4:
        return None
    msg_len = struct.unpack("<I", raw_len)[0]
    if msg_len == 0 or msg_len > 10 * 1024 * 1024:
        return None
    raw_body = stream.read(msg_len)
    if len(raw_body) < msg_len:
        return None
    return json.loads(raw_body.decode("utf-8"))


class BrowserBridgeHandler:
    """Handles Native Messaging requests from the Chrome/Edge/Firefox USB-Key extension."""

    def __init__(self, store: ConfigStore, store_data_dir: Optional[str] = None) -> None:
        self.store = store
        self.store_data_dir = store_data_dir or os.path.join(store.config_dir, "store_data")
        self.pw_vault = PasswordVault(self.store_data_dir, store.master_secret)
        self.ext_vault = ExternalKeyVault(store)

    def handle(self, request: Dict[str, Any]) -> Dict[str, Any]:
        action = str(request.get("action", "")).strip()
        if action == "ping":
            return {"ok": True, "version": __version__, "devices": self.store.device_count()}

        if action == "list_credentials":
            domain = str(request.get("domain", "")).strip().lower()
            items = []
            for rec in self.pw_vault.list_entries():
                if not domain or domain in rec["site"].lower():
                    items.append({
                        "entry_id": rec["entry_id"],
                        "site": rec["site"],
                        "username": rec["username"],
                    })
            return {"ok": True, "credentials": items}

        if action == "get_credential":
            entry_id = str(request.get("entry_id", "")).strip()
            entry = self.pw_vault.get_entry(entry_id)
            if not entry:
                return {"ok": False, "error": "Credential not found."}
            return {"ok": True, "credential": entry}

        if action == "get_totp":
            key_id = str(request.get("key_id", "")).strip()
            secret = self.ext_vault.reveal_key(key_id)
            if not secret:
                return {"ok": False, "error": "TOTP key not found."}
            try:
                return {"ok": True, "code": generate_totp_code(secret)}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        return {"ok": False, "error": f"Unknown action: {action}"}


def build_native_host_manifest(
    host_executable: str,
    extension_id: str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    browser: str = "chrome",
) -> Dict[str, Any]:
    """Build a Native Messaging host manifest for Chrome/Edge or Firefox."""
    manifest: Dict[str, Any] = {
        "name": NATIVE_HOST_NAME,
        "description": "USB-Key v2.3 Hardware Vault Native Messaging Bridge",
        "path": host_executable,
        "type": "stdio",
    }
    if browser.lower() == "firefox":
        manifest["allowed_extensions"] = ["usbkey@usbkey.local"]
    else:
        manifest["allowed_origins"] = [f"chrome-extension://{extension_id}/"]
    return manifest


def serve_stdio() -> None:
    """Run the Native Messaging host loop on stdin/stdout."""
    store = ConfigStore()
    handler = BrowserBridgeHandler(store)
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer
    while True:
        msg = read_native_message(in_stream)
        if msg is None:
            break
        resp = handler.handle(msg)
        out_stream.write(encode_native_message(resp))
        out_stream.flush()


if __name__ == "__main__":
    serve_stdio()
