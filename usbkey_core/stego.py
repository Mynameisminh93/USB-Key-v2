"""Steganography Keyfile Mode: hide encrypted USB-Key payload inside a valid PNG image.

Uses a private ancillary PNG chunk (`ukEy`) injected before `IEND`, so the resulting file
opens as an ordinary PNG photo in all image viewers while carrying an authenticated,
encrypted USB-Key payload.
"""

from __future__ import annotations

import struct
import zlib
from typing import Optional

from .crypto import decrypt_secret_blob, encrypt_secret_blob

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
STEGO_CHUNK_TYPE = b"ukEy"


def create_minimal_png(width: int = 16, height: int = 16, rgb: tuple[int, int, int] = (46, 160, 67)) -> bytes:
    """Create a valid minimal RGB PNG image using pure stdlib (zlib + struct)."""
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    row = b"\x00" + (bytes(rgb) * width)
    idat = zlib.compress(row * height, level=6)
    return PNG_SIGNATURE + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def embed_key_in_png(
    cover_png_path: str,
    output_png_path: str,
    master_secret_hex: str,
    keyfile_json_text: str,
) -> str:
    """Encrypt `keyfile_json_text` and embed it inside a valid PNG image before `IEND`."""
    with open(cover_png_path, "rb") as fh:
        raw = fh.read()
    if not raw.startswith(PNG_SIGNATURE):
        raise ValueError("Cover file is not a valid PNG image.")

    token_bytes = encrypt_secret_blob(master_secret_hex, keyfile_json_text).encode("ascii")
    crc = zlib.crc32(STEGO_CHUNK_TYPE + token_bytes) & 0xFFFFFFFF
    stego_chunk = struct.pack(">I", len(token_bytes)) + STEGO_CHUNK_TYPE + token_bytes + struct.pack(">I", crc)

    # Parse PNG chunks and insert `ukEy` right before `IEND` (stripping any previous `ukEy`)
    out = bytearray(PNG_SIGNATURE)
    pos = len(PNG_SIGNATURE)
    inserted = False
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > len(raw):
            raise ValueError("Corrupted PNG chunk boundary.")
        if ctype == STEGO_CHUNK_TYPE:
            pos = chunk_end
            continue
        if ctype == b"IEND":
            out.extend(stego_chunk)
            inserted = True
        out.extend(raw[pos:chunk_end])
        pos = chunk_end

    if not inserted:
        raise ValueError("PNG image is missing an IEND chunk.")

    with open(output_png_path, "wb") as fh:
        fh.write(out)
    return output_png_path


def extract_key_from_png(stego_png_path: str, master_secret_hex: str) -> Optional[str]:
    """Extract and decrypt the hidden USB-Key payload from a PNG image; returns None if missing/tampered."""
    with open(stego_png_path, "rb") as fh:
        raw = fh.read()
    if not raw.startswith(PNG_SIGNATURE):
        return None

    pos = len(PNG_SIGNATURE)
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        expected_crc = struct.unpack(">I", raw[pos + 8 + length : pos + 12 + length])[0]
        if ctype == STEGO_CHUNK_TYPE:
            actual_crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
            if actual_crc != expected_crc:
                return None
            return decrypt_secret_blob(master_secret_hex, data.decode("ascii"))
        pos += 12 + length
    return None
