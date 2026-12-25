"""Auto-Updater (GitHub Releases + SHA-256 verification) and Verified VeraCrypt Downloader."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import platform
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from . import __version__

APP_GITHUB_REPO = "Mynameisminh93/USB-Key-v2"
VERACRYPT_GITHUB_REPO = "veracrypt/VeraCrypt"


def parse_semver(tag: str) -> Tuple[int, ...]:
    cleaned = tag.strip().lstrip("vV")
    parts = []
    for token in cleaned.split("."):
        num = "".join(ch for ch in token if ch.isdigit())
        parts.append(int(num) if num else 0)
    return tuple(parts or [0])


def compute_sha256(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_file_sha256(file_path: str, expected_hex: str) -> bool:
    actual = compute_sha256(file_path).lower()
    return hmac.compare_digest(actual, expected_hex.strip().lower())


@dataclass
class ReleaseInfo:
    repo: str
    tag_name: str
    html_url: str
    assets: List[Dict[str, Any]]
    update_available: bool = False


def fetch_latest_github_release(repo: str, timeout: float = 10.0) -> Dict[str, Any]:
    """Fetch latest release JSON metadata from the GitHub Releases API."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"USB-Key/{__version__}",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check_app_update(current_version: str = __version__, repo: str = APP_GITHUB_REPO) -> ReleaseInfo:
    """Check if a newer version of USB-Key is available on GitHub Releases."""
    data = fetch_latest_github_release(repo)
    tag = str(data.get("tag_name", "v0.0.0"))
    is_newer = parse_semver(tag) > parse_semver(current_version)
    return ReleaseInfo(
        repo=repo,
        tag_name=tag,
        html_url=str(data.get("html_url", f"https://github.com/{repo}/releases")),
        assets=list(data.get("assets", [])),
        update_available=is_newer,
    )


def fetch_latest_veracrypt_release() -> ReleaseInfo:
    """Fetch latest official VeraCrypt release metadata from GitHub."""
    data = fetch_latest_github_release(VERACRYPT_GITHUB_REPO)
    return ReleaseInfo(
        repo=VERACRYPT_GITHUB_REPO,
        tag_name=str(data.get("tag_name", "")),
        html_url=str(data.get("html_url", f"https://github.com/{VERACRYPT_GITHUB_REPO}/releases")),
        assets=list(data.get("assets", [])),
        update_available=True,
    )


def pick_veracrypt_asset_for_os(assets: List[Dict[str, Any]], system: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Select the best VeraCrypt installer asset for the current OS."""
    os_name = (system or platform.system()).lower()
    for asset in assets:
        name = str(asset.get("name", "")).lower()
        if os_name == "windows" and name.endswith(".exe") and "setup" in name and "x64" in name:
            return asset
        if os_name == "darwin" and name.endswith(".dmg"):
            return asset
        if os_name == "linux" and (name.endswith(".deb") or name.endswith(".tar.bz2")):
            return asset
    return None


def download_and_verify(
    url: str,
    dest_path: str,
    expected_sha256: Optional[str] = None,
    timeout: float = 60.0,
) -> Tuple[str, str]:
    """Download a file from `url` to `dest_path` and optionally verify its SHA-256 digest."""
    os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": f"USB-Key/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest_path, "wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)

    digest = compute_sha256(dest_path)
    if expected_sha256 and not hmac.compare_digest(digest.lower(), expected_sha256.strip().lower()):
        try:
            os.remove(dest_path)
        except OSError:
            pass
        raise ValueError(f"SHA-256 mismatch! Expected {expected_sha256}, got {digest}.")
    return dest_path, digest
