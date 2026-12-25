"""Shamir's Secret Sharing (M-of-N) over GF(256) using pure Python stdlib.

Splits a Master Recovery Key (or any secret bytes) into N shares such that:
- Any M shares reconstruct the exact original secret.
- Any M-1 or fewer shares reveal zero information about the secret.
"""

from __future__ import annotations

import secrets
from typing import List, Tuple

# AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B)
_GF_POLY = 0x11B


def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= _GF_POLY & 0xFF
        b >>= 1
    return res


def _gf_pow(base: int, exp: int) -> int:
    res = 1
    while exp > 0:
        if exp & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return res


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(256).")
    return _gf_pow(a, 254)


def _eval_poly(coeffs: List[int], x: int) -> int:
    y = 0
    for coeff in reversed(coeffs):
        y = _gf_mul(y, x) ^ coeff
    return y


def split_secret(secret_bytes: bytes, threshold: int, total_shares: int) -> List[str]:
    """Split `secret_bytes` into `total_shares` hex-encoded shares with threshold `threshold`."""
    if not secret_bytes:
        raise ValueError("Secret cannot be empty.")
    if threshold < 2 or threshold > total_shares or total_shares > 255:
        raise ValueError("Require 2 <= threshold <= total_shares <= 255.")

    share_buffers = [bytearray() for _ in range(total_shares)]
    for byte_val in secret_bytes:
        coeffs = [byte_val] + [secrets.randbelow(256) for _ in range(threshold - 1)]
        for x in range(1, total_shares + 1):
            share_buffers[x - 1].append(_eval_poly(coeffs, x))

    return [f"{idx:02x}:{buf.hex()}" for idx, buf in enumerate(share_buffers, start=1)]


def combine_shares(shares: List[str]) -> bytes:
    """Reconstruct the original secret bytes from M or more shares using Lagrange interpolation."""
    if len(shares) < 2:
        raise ValueError("Need at least 2 shares to reconstruct.")

    parsed: List[Tuple[int, bytes]] = []
    seen_x = set()
    for s in shares:
        x_hex, data_hex = s.strip().split(":", 1)
        x = int(x_hex, 16)
        if x in seen_x or not (1 <= x <= 255):
            raise ValueError(f"Invalid or duplicate share index: {x}")
        seen_x.add(x)
        parsed.append((x, bytes.fromhex(data_hex)))

    secret_len = len(parsed[0][1])
    if any(len(d) != secret_len for _, d in parsed):
        raise ValueError("All shares must have identical length.")

    xs = [p[0] for p in parsed]
    out = bytearray(secret_len)
    for byte_idx in range(secret_len):
        val = 0
        for i, (xi, yi_bytes) in enumerate(parsed):
            yi = yi_bytes[byte_idx]
            num = 1
            den = 1
            for j, xj in enumerate(xs):
                if i == j:
                    continue
                num = _gf_mul(num, xj)
                den = _gf_mul(den, xi ^ xj)
            lagrange = _gf_mul(num, _gf_inv(den))
            val ^= _gf_mul(yi, lagrange)
        out[byte_idx] = val
    return bytes(out)
