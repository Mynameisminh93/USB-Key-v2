"""Hardware-Bound File Signing & Verification for USB-Key v2.5."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from typing import Any, Dict, Tuple


def _file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sign_file(
    file_path: str,
    master_secret_hex: str,
    device_id: str,
    sig_output_path: str | None = None,
) -> Tuple[str, Dict[str, Any]]:
    """Sign `file_path` with an HMAC-SHA256 signature bound to `device_id` and `master_secret_hex`."""
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    digest = _file_sha256(file_path)
    ts = datetime.now(timezone.utc).isoformat()
    filename = os.path.basename(file_path)
    msg = f"USBKEY-SIG-V2|{device_id}|{filename}|{digest}|{ts}".encode("utf-8")
    sig = hmac.new(bytes.fromhex(master_secret_hex), msg, hashlib.sha256).hexdigest()

    record: Dict[str, Any] = {
        "version": 2,
        "filename": filename,
        "device_id": device_id,
        "sha256": digest,
        "signed_at": ts,
        "signature": sig,
    }
    out_path = sig_output_path or f"{file_path}.usbkey_sig.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2)
    return out_path, record


def verify_file_signature(
    file_path: str,
    sig_path: str,
    master_secret_hex: str,
) -> Tuple[bool, str]:
    """Verify both the file's SHA-256 digest and its hardware-bound HMAC signature."""
    if not os.path.isfile(file_path) or not os.path.isfile(sig_path):
        return False, "Target file or signature file does not exist."
    try:
        with open(sig_path, "r", encoding="utf-8") as fh:
            rec = json.load(fh)
        actual_sha = _file_sha256(file_path)
        if not hmac.compare_digest(actual_sha, str(rec["sha256"])):
            return False, "File content modified (SHA-256 mismatch)."
        msg = f"USBKEY-SIG-V2|{rec['device_id']}|{rec['filename']}|{rec['sha256']}|{rec['signed_at']}".encode("utf-8")
        expected_sig = hmac.new(bytes.fromhex(master_secret_hex), msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, str(rec["signature"])):
            return False, "Hardware signature invalid (wrong key or tampered signature)."
        return True, f"Verified signature from device {rec['device_id']} at {rec['signed_at']}."
    except Exception as exc:
        return False, f"Signature verification error: {exc}"
