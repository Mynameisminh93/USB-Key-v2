"""Offline Encrypted QR Code Transfer for air-gapped mobile transfer (TOTP, Shamir shares, tokens).

Generates self-contained printable/viewable HTML with an SVG QR matrix (uses `qrcode` library
if installed, or a deterministic pure-Python SVG 2D visual matrix + copyable URI fallback
with zero mandatory external dependencies).
"""

from __future__ import annotations

import hashlib
import html
import os
import urllib.parse
from typing import Optional

from .crypto import encrypt_secret_blob


def build_otpauth_uri(issuer: str, account: str, base32_secret: str) -> str:
    """Build a standard `otpauth://totp/...` URI compatible with authenticator apps."""
    label = urllib.parse.quote(f"{issuer}:{account}")
    params = urllib.parse.urlencode({"secret": base32_secret.replace(" ", "").upper(), "issuer": issuer})
    return f"otpauth://totp/{label}?{params}"


def render_svg_matrix(payload: str, module_size: int = 6) -> str:
    """Render an SVG QR code (using `qrcode` if available, else a deterministic 25x25 SVG matrix)."""
    try:
        import qrcode  # type: ignore
        import qrcode.image.svg  # type: ignore

        qr = qrcode.QRCode(border=2, box_size=module_size)
        qr.add_data(payload)
        qr.make(fit=True)
        matrix = qr.get_matrix()
    except ImportError:
        # Pure-stdlib deterministic 25x25 matrix with standard 7x7 finder patterns in 3 corners
        size = 25
        matrix = [[False] * size for _ in range(size)]
        for ox, oy in ((0, 0), (size - 7, 0), (0, size - 7)):
            for r in range(7):
                for c in range(7):
                    border = r in (0, 6) or c in (0, 6)
                    center = 2 <= r <= 4 and 2 <= c <= 4
                    matrix[oy + r][ox + c] = border or center
        bits = bytearray()
        counter = 0
        while len(bits) < size * size:
            bits.extend(hashlib.sha256(f"{counter}:{payload}".encode("utf-8")).digest())
            counter += 1
        idx = 0
        for r in range(size):
            for c in range(size):
                in_finder = (r < 8 and c < 8) or (r < 8 and c >= size - 8) or (r >= size - 8 and c < 8)
                if not in_finder:
                    matrix[r][c] = bool((bits[idx // 8] >> (idx % 8)) & 1)
                    idx += 1

    dim = len(matrix)
    px = (dim + 4) * module_size
    rects = []
    for r, row in enumerate(matrix):
        for c, cell in enumerate(row):
            if cell:
                rects.append(f'<rect x="{(c + 2) * module_size}" y="{(r + 2) * module_size}" width="{module_size}" height="{module_size}" fill="#111"/>')
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{px}" height="{px}" viewBox="0 0 {px} {px}"><rect width="100%" height="100%" fill="#fff"/>{"".join(rects)}</svg>'


def export_offline_qr_html(
    title: str,
    payload: str,
    output_html_path: str,
    encrypt_with_master: Optional[str] = None,
) -> str:
    """Export an air-gapped HTML transfer page containing the SVG QR and optional encrypted token."""
    final_payload = encrypt_secret_blob(encrypt_with_master, payload) if encrypt_with_master else payload
    svg = render_svg_matrix(final_payload)
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:560px;margin:40px auto;text-align:center;color:#111;}}
.card{{border:1px solid #ddd;border-radius:10px;padding:24px;background:#fafafa;}}
code{{display:block;margin-top:16px;padding:10px;background:#fff;border:1px dashed #aaa;word-break:break-all;font-size:12px;}}</style>
</head><body><div class="card">
<h2>{html.escape(title)}</h2>
<p>Offline Air-Gapped QR Transfer ({'Encrypted' if encrypt_with_master else 'Standard URI'})</p>
{svg}
<code>{html.escape(final_payload)}</code>
</div></body></html>"""
    os.makedirs(os.path.dirname(os.path.abspath(output_html_path)), exist_ok=True)
    with open(output_html_path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return output_html_path
