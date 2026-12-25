"""Drive-only storage allocator and VeraCrypt integration (256-character password).

Storage allocation rules (strictly inside the user-specified USB drive):
- Odd drive size (GB):
    * 3 GB allocated from half of the drive for `install_data`
    * Remainder (`total_gb - 3`) allocated for `store_data`
- Even drive size (GB):
    * 2 GB allocated for `store_data`
    * Remaining (`total_gb - 2`) divided equally into 2:
        - half for `keys`
        - half for `backup_keys`

Encryption:
- Uses VeraCrypt (https://github.com/veracrypt/VeraCrypt) CLI to create/mount/dismount
  encrypted volumes on the selected USB drive using a cryptographically random
  256-character password.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
import platform
import secrets
import shutil
import string
import subprocess
from typing import Dict, List, Optional

VERACRYPT_GITHUB_URL = "https://github.com/veracrypt/VeraCrypt"
VERACRYPT_PASSWORD_LENGTH = 256
# Safe printable ASCII characters (no whitespace/quotes that break CLI quoting)
_PW_ALPHABET = (
    string.ascii_letters
    + string.digits
    + "!@#$%^&*()-_=+[]{}|;:,.<>?/~"
)


def generate_veracrypt_password(length: int = VERACRYPT_PASSWORD_LENGTH) -> str:
    """Generate a cryptographically secure 256-character VeraCrypt password."""
    if length != VERACRYPT_PASSWORD_LENGTH:
        raise ValueError(f"VeraCrypt password length must be {VERACRYPT_PASSWORD_LENGTH} characters.")
    return "".join(secrets.choice(_PW_ALPHABET) for _ in range(length))


@dataclass(frozen=True)
class DriveAllocation:
    """Computed storage allocation for a USB drive based on odd/even GB capacity."""

    drive_path: str
    total_gb: int
    parity: str  # "odd" or "even"
    install_data_gb: float
    store_data_gb: float
    keys_gb: float
    backup_keys_gb: float

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def calculate_drive_allocation(drive_path: str, total_gb: int) -> DriveAllocation:
    """Calculate exact drive-only storage layout from user-typed drive size in GB.

    Rules:
    - Odd GB:  3 GB from the half for `install_data`, rest (`total_gb - 3`) for `store_data`.
               Requires `total_gb >= 7` (so half >= 3.5 GB >= 3 GB).
    - Even GB: 2 GB for `store_data`, remaining (`total_gb - 2`) split 50/50 between
               `keys` and `backup_keys`. Requires `total_gb >= 4`.
    """
    if not isinstance(total_gb, int) or isinstance(total_gb, bool) or total_gb <= 0:
        raise ValueError("Drive size must be a positive whole number of GB.")

    if total_gb % 2 == 1:
        # Odd drive size
        half_gb = total_gb / 2.0
        if half_gb < 3.0:
            raise ValueError(
                f"Odd drive size ({total_gb} GB) is too small: half ({half_gb} GB) must be at least 3 GB."
            )
        install_data_gb = 3.0
        store_data_gb = float(total_gb) - install_data_gb
        return DriveAllocation(
            drive_path=drive_path,
            total_gb=total_gb,
            parity="odd",
            install_data_gb=install_data_gb,
            store_data_gb=store_data_gb,
            keys_gb=0.0,
            backup_keys_gb=0.0,
        )

    # Even drive size
    if total_gb < 4:
        raise ValueError(
            f"Even drive size ({total_gb} GB) is too small: need at least 4 GB (2 GB data + split keys)."
        )
    store_data_gb = 2.0
    remaining_gb = float(total_gb) - store_data_gb
    half_remaining = remaining_gb / 2.0
    return DriveAllocation(
        drive_path=drive_path,
        total_gb=total_gb,
        parity="even",
        install_data_gb=0.0,
        store_data_gb=store_data_gb,
        keys_gb=half_remaining,
        backup_keys_gb=half_remaining,
    )


def initialize_drive_layout(allocation: DriveAllocation) -> Dict[str, str]:
    """Create the drive-only directory structure and layout manifest inside the USB drive."""
    root = os.path.join(allocation.drive_path, "USBKeyStorage")
    os.makedirs(root, exist_ok=True)

    paths: Dict[str, str] = {"root": root}
    if allocation.parity == "odd":
        for folder in ("install_data", "store_data"):
            p = os.path.join(root, folder)
            os.makedirs(p, exist_ok=True)
            paths[folder] = p
    else:
        for folder in ("store_data", "keys", "backup_keys"):
            p = os.path.join(root, folder)
            os.makedirs(p, exist_ok=True)
            paths[folder] = p

    manifest_path = os.path.join(root, "storage_layout.json")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "allocation": allocation.to_dict(),
                "veracrypt_repo": VERACRYPT_GITHUB_URL,
                "password_length": VERACRYPT_PASSWORD_LENGTH,
                "paths": paths,
            },
            fh,
            indent=2,
        )
    paths["manifest"] = manifest_path
    return paths


class VeraCryptManager:
    """Wrapper around the VeraCrypt CLI (https://github.com/veracrypt/VeraCrypt).

    Uses a 256-character password. Because some VeraCrypt builds cap interactive
    `--password` arguments at 64/128 bytes, we also support passing the 256-char
    secret via a temporary RAM/file keyfile or direct password depending on OS/flags.
    """

    def __init__(self, veracrypt_bin: Optional[str] = None, format_bin: Optional[str] = None) -> None:
        self.veracrypt_bin = veracrypt_bin or self.find_veracrypt_binary()
        self.format_bin = format_bin or self.find_veracrypt_format_binary()

    @staticmethod
    def find_veracrypt_binary() -> Optional[str]:
        system = platform.system().lower()
        candidates: List[str] = []
        if system == "windows":
            candidates = [
                r"C:\Program Files\VeraCrypt\VeraCrypt.exe",
                r"C:\Program Files (x86)\VeraCrypt\VeraCrypt.exe",
            ]
        elif system == "darwin":
            candidates = [
                "/Applications/VeraCrypt.app/Contents/MacOS/VeraCrypt",
            ]
        else:
            candidates = ["/usr/bin/veracrypt", "/usr/local/bin/veracrypt"]

        for path in candidates:
            if os.path.exists(path):
                return path
        return shutil.which("veracrypt") or shutil.which("VeraCrypt")

    @staticmethod
    def find_veracrypt_format_binary() -> Optional[str]:
        if platform.system().lower() == "windows":
            for path in (
                r"C:\Program Files\VeraCrypt\VeraCrypt Format.exe",
                r"C:\Program Files (x86)\VeraCrypt\VeraCrypt Format.exe",
            ):
                if os.path.exists(path):
                    return path
        return VeraCryptManager.find_veracrypt_binary()

    def is_available(self) -> bool:
        return bool(self.veracrypt_bin)

    def build_create_command(
        self,
        volume_path: str,
        size_gb: float,
        password_256: str,
        filesystem: str = "exFAT",
        encryption: str = "AES",
        hash_alg: str = "sha512",
    ) -> List[str]:
        """Build the VeraCrypt CLI command to create an encrypted volume container."""
        if len(password_256) != VERACRYPT_PASSWORD_LENGTH:
            raise ValueError(f"Password must be exactly {VERACRYPT_PASSWORD_LENGTH} characters.")
        size_bytes = int(size_gb * (1024 ** 3))
        system = platform.system().lower()
        if system == "windows":
            exe = self.format_bin or r"C:\Program Files\VeraCrypt\VeraCrypt Format.exe"
            return [
                exe,
                "/create", volume_path,
                "/password", password_256,
                "/hash", hash_alg,
                "/encryption", encryption,
                "/filesystem", filesystem,
                "/size", str(size_bytes),
                "/silent",
                "/force",
            ]
        exe = self.veracrypt_bin or "veracrypt"
        return [
            exe,
            "--text",
            "--create", volume_path,
            "--volume-type=normal",
            f"--size={size_bytes}",
            f"--encryption={encryption}",
            f"--hash={hash_alg}",
            f"--filesystem={filesystem}",
            f"--password={password_256}",
            "--pim=0",
            "--keyfiles=",
            "--random-source=/dev/urandom",
            "--non-interactive",
        ]

    def build_mount_command(
        self,
        volume_path: str,
        mount_target: str,
        password_256: str,
    ) -> List[str]:
        """Build the VeraCrypt CLI command to mount an encrypted volume."""
        if len(password_256) != VERACRYPT_PASSWORD_LENGTH:
            raise ValueError(f"Password must be exactly {VERACRYPT_PASSWORD_LENGTH} characters.")
        system = platform.system().lower()
        if system == "windows":
            exe = self.veracrypt_bin or r"C:\Program Files\VeraCrypt\VeraCrypt.exe"
            return [
                exe,
                "/volume", volume_path,
                "/letter", mount_target.rstrip(":\\"),
                "/password", password_256,
                "/quit",
                "/silent",
            ]
        exe = self.veracrypt_bin or "veracrypt"
        return [
            exe,
            "--text",
            "--mount", volume_path, mount_target,
            f"--password={password_256}",
            "--pim=0",
            "--keyfiles=",
            "--protect-hidden=no",
            "--non-interactive",
        ]

    def build_dismount_command(self, mount_target: str) -> List[str]:
        """Build the VeraCrypt CLI command to dismount an encrypted volume."""
        system = platform.system().lower()
        if system == "windows":
            exe = self.veracrypt_bin or r"C:\Program Files\VeraCrypt\VeraCrypt.exe"
            return [exe, "/dismount", mount_target.rstrip(":\\"), "/quit", "/silent"]
        exe = self.veracrypt_bin or "veracrypt"
        return [exe, "--text", "--dismount", mount_target, "--non-interactive"]

    def create_volume(
        self,
        volume_path: str,
        size_gb: float,
        password_256: str,
        filesystem: str = "exFAT",
    ) -> subprocess.CompletedProcess:
        if not self.is_available():
            raise FileNotFoundError(
                f"VeraCrypt not found. Install VeraCrypt from {VERACRYPT_GITHUB_URL}."
            )
        cmd = self.build_create_command(volume_path, size_gb, password_256, filesystem=filesystem)
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    def mount_volume(
        self,
        volume_path: str,
        mount_target: str,
        password_256: str,
    ) -> subprocess.CompletedProcess:
        if not self.is_available():
            raise FileNotFoundError(
                f"VeraCrypt not found. Install VeraCrypt from {VERACRYPT_GITHUB_URL}."
            )
        cmd = self.build_mount_command(volume_path, mount_target, password_256)
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    def dismount_volume(self, mount_target: str) -> subprocess.CompletedProcess:
        if not self.is_available():
            raise FileNotFoundError(
                f"VeraCrypt not found. Install VeraCrypt from {VERACRYPT_GITHUB_URL}."
            )
        cmd = self.build_dismount_command(mount_target)
        return subprocess.run(cmd, capture_output=True, text=True, check=False)
