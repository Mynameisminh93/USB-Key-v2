"""Cryptographic primitives for USB-Key v2 (stdlib-only, cross-platform).

Provides:
- Salted scrypt PIN hashing and constant-time verification
- 256-bit random keyfile secret generation
- Hardware-bound HMAC-SHA256 verification (binds keyfile to device_id + model)
- Authenticated encryption (PBKDF2/HKDF-like SHA-256 CTR + HMAC-SHA256) for external keys
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from typing import Any, Dict, Optional

# scrypt parameters (N=2^14, r=8, p=1) - strong and fast across platforms
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
KEYFILE_MAGIC = "USBKEY-V2"


def generate_random_secret(num_bytes: int = 32) -> str:
    """Return a URL-safe hex-encoded cryptographically random secret."""
    return secrets.token_hex(num_bytes)


def hash_pin(pin: str, salt_hex: Optional[str] = None) -> Dict[str, Any]:
    """Hash a PIN using salted scrypt."""
    if not pin or len(pin) < 6:
        raise ValueError("PIN must be at least 6 characters long.")
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.scrypt(
        pin.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return {
        "algorithm": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt": salt.hex(),
        "hash": dk.hex(),
    }


def verify_pin(pin: str, pin_record: Dict[str, Any]) -> bool:
    """Verify a PIN against a stored scrypt record in constant time."""
    if not pin or not pin_record:
        return False
    try:
        salt = bytes.fromhex(pin_record["salt"])
        expected = bytes.fromhex(pin_record["hash"])
        n = int(pin_record.get("n", SCRYPT_N))
        r = int(pin_record.get("r", SCRYPT_R))
        p = int(pin_record.get("p", SCRYPT_P))
        dk = hashlib.scrypt(
            pin.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
        return hmac.compare_digest(dk, expected)
    except (KeyError, ValueError, TypeError):
        return False


def compute_device_hmac(
    master_secret_hex: str,
    device_id: str,
    model: str,
    keyfile_secret_hex: str,
) -> str:
    """Compute an HMAC-SHA256 binding a keyfile secret to a specific USB device."""
    key = bytes.fromhex(master_secret_hex)
    msg = f"{KEYFILE_MAGIC}|{device_id.strip()}|{model.strip()}|{keyfile_secret_hex.strip()}".encode(
        "utf-8"
    )
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_device_hmac(
    master_secret_hex: str,
    device_id: str,
    model: str,
    keyfile_secret_hex: str,
    expected_digest_hex: str,
) -> bool:
    """Constant-time verification of a hardware-bound keyfile HMAC."""
    try:
        actual = compute_device_hmac(
            master_secret_hex, device_id, model, keyfile_secret_hex
        )
        return hmac.compare_digest(actual, expected_digest_hex)
    except (ValueError, TypeError):
        return False


def build_keyfile_payload(device_id: str, model: str, keyfile_secret_hex: str) -> str:
    """Build JSON payload stored on the USB drive as .usbkey_v2.json."""
    payload = {
        "version": 2,
        "magic": KEYFILE_MAGIC,
        "device_id": device_id,
        "model": model,
        "secret": keyfile_secret_hex,
    }
    return json.dumps(payload, indent=2)


def parse_keyfile_payload(raw_text: str) -> Optional[Dict[str, Any]]:
    """Parse and validate the structure of a USB keyfile payload."""
    try:
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            return None
        if data.get("magic") != KEYFILE_MAGIC or data.get("version") != 2:
            return None
        if not all(
            isinstance(data.get(k), str) and data.get(k)
            for k in ("device_id", "model", "secret")
        ):
            return None
        return data
    except (ValueError, TypeError):
        return None


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a deterministic SHA-256 CTR keystream."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_secret_blob(master_secret_hex: str, plaintext: str) -> str:
    """Encrypt and authenticate a secret string (Encrypt-then-MAC, stdlib-only)."""
    master = bytes.fromhex(master_secret_hex)
    enc_key = hmac.new(master, b"usbkey-v2-enc", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"usbkey-v2-mac", hashlib.sha256).digest()
    nonce = secrets.token_bytes(16)
    pt_bytes = plaintext.encode("utf-8")
    ks = _keystream(enc_key, nonce, len(pt_bytes))
    ct = bytes(a ^ b for a, b in zip(pt_bytes, ks))
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")


def decrypt_secret_blob(master_secret_hex: str, token: str) -> Optional[str]:
    """Verify MAC and decrypt a secret blob; returns None if tampered."""
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        if len(raw) < 48:
            return None
        nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
        master = bytes.fromhex(master_secret_hex)
        enc_key = hmac.new(master, b"usbkey-v2-enc", hashlib.sha256).digest()
        mac_key = hmac.new(master, b"usbkey-v2-mac", hashlib.sha256).digest()
        expected_tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        ks = _keystream(enc_key, nonce, len(ct))
        pt = bytes(a ^ b for a, b in zip(ct, ks))
        return pt.decode("utf-8")
    except Exception:
        return None
