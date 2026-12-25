"""Windows Hello recognition and key-sealing bridge for USB-Key v2.

Provides:
- Availability check via WinRT `KeyCredentialManager.IsSupportedAsync()`
- Credential registration in Windows Hello (`KeyCredentialManager.RequestCreateAsync`)
- DPAPI (`CryptProtectData` / `CryptUnprotectData`) sealing of the 256-character
  VeraCrypt password, gated behind Windows Hello `UserConsentVerifier` verification
- Cross-platform encrypted fallback (Encrypt-then-MAC) on Linux/macOS
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import platform
import shutil
import subprocess
from typing import Optional

from .auth_providers import BiometricProvider
from .crypto import decrypt_secret_blob, encrypt_secret_blob


@dataclass
class HelloStatus:
    supported: bool
    registered: bool
    message: str


class WindowsHelloBridge:
    """Integrates USB-Key with Windows Hello (Fingerprint, Face ID, Hello PIN)."""

    CREDENTIAL_NAME = "USBKeyV2_VeraCrypt_Master"

    @staticmethod
    def is_windows() -> bool:
        return platform.system().lower() == "windows"

    @classmethod
    def check_support(cls) -> HelloStatus:
        """Check whether Windows Hello KeyCredentialManager is supported on this machine."""
        if not cls.is_windows():
            methods = BiometricProvider.detect_available_methods()
            return HelloStatus(
                supported=bool(methods),
                registered=False,
                message=f"Non-Windows OS; available biometrics: {', '.join(methods) or 'none'}",
            )

        shell = shutil.which("powershell") or shutil.which("pwsh")
        if not shell:
            return HelloStatus(False, False, "PowerShell not available.")

        ps = (
            "Add-Type -AssemblyName System.Runtime.WindowsRuntime; "
            "$null = [Windows.Security.Credentials.KeyCredentialManager,Windows.Security.Credentials,ContentType=WindowsRuntime]; "
            "$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | "
            "Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and "
            "$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; "
            "$op = [Windows.Security.Credentials.KeyCredentialManager]::IsSupportedAsync(); "
            "$task = $asTask.MakeGenericMethod([bool]).Invoke($null, @($op)); "
            "$task.Wait(-1) | Out-Null; Write-Output $task.Result"
        )
        try:
            proc = subprocess.run([shell, "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=15, check=False)
            supported = (proc.stdout or "").strip().lower() == "true"
            return HelloStatus(
                supported=supported,
                registered=False,
                message="Windows Hello is supported." if supported else f"Windows Hello unavailable: {proc.stdout.strip() or proc.stderr.strip()}",
            )
        except Exception as exc:
            return HelloStatus(False, False, f"Windows Hello check failed: {exc}")

    @classmethod
    def register_usb_key(cls, device_id: str) -> HelloStatus:
        """Register this USB-Key with Windows Hello so Windows Hello recognizes it."""
        if not cls.is_windows():
            return HelloStatus(False, False, "Windows Hello registration is only available on Windows.")

        shell = shutil.which("powershell") or shutil.which("pwsh")
        if not shell:
            return HelloStatus(False, False, "PowerShell not available.")

        cred_name = f"{cls.CREDENTIAL_NAME}_{device_id[-12:]}".replace("'", "")
        ps = (
            "Add-Type -AssemblyName System.Runtime.WindowsRuntime; "
            "$null = [Windows.Security.Credentials.KeyCredentialManager,Windows.Security.Credentials,ContentType=WindowsRuntime]; "
            "$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | "
            "Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and "
            "$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; "
            f"$op = [Windows.Security.Credentials.KeyCredentialManager]::RequestCreateAsync('{cred_name}', "
            "[Windows.Security.Credentials.KeyCredentialCreationOption]::ReplaceExisting); "
            "$task = $asTask.MakeGenericMethod([Windows.Security.Credentials.KeyCredentialRetrievalResult]).Invoke($null, @($op)); "
            "$task.Wait(-1) | Out-Null; Write-Output $task.Result.Status.ToString()"
        )
        try:
            proc = subprocess.run([shell, "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60, check=False)
            status = (proc.stdout or "").strip()
            ok = status == "Success"
            return HelloStatus(
                supported=True,
                registered=ok,
                message=f"Windows Hello credential status: {status or proc.stderr.strip()}",
            )
        except Exception as exc:
            return HelloStatus(False, False, f"Windows Hello registration error: {exc}")

    @classmethod
    def seal_veracrypt_password(cls, master_secret_hex: str, password_256: str) -> str:
        """Seal the 256-char VeraCrypt password (Windows DPAPI on Windows, AEAD fallback elsewhere)."""
        if cls.is_windows():
            try:
                import win32crypt  # type: ignore
                protected = win32crypt.CryptProtectData(
                    password_256.encode("utf-8"),
                    cls.CREDENTIAL_NAME,
                    None,
                    None,
                    None,
                    0,
                )
                return "DPAPI:" + base64.b64encode(protected).decode("ascii")
            except Exception:
                pass
        return "AEAD:" + encrypt_secret_blob(master_secret_hex, password_256)

    @classmethod
    def unseal_veracrypt_password(
        cls,
        master_secret_hex: str,
        sealed_blob: str,
        require_hello: bool = True,
    ) -> Optional[str]:
        """Verify Windows Hello (when requested) and unseal the 256-char VeraCrypt password."""
        if require_hello:
            bio = BiometricProvider.verify("Unlock VeraCrypt USB-Key with Windows Hello")
            if not bio.success:
                return None

        if sealed_blob.startswith("DPAPI:") and cls.is_windows():
            try:
                import win32crypt  # type: ignore
                raw = base64.b64decode(sealed_blob[len("DPAPI:"):].encode("ascii"))
                _desc, plaintext = win32crypt.CryptUnprotectData(raw, None, None, None, 0)
                return plaintext.decode("utf-8")
            except Exception:
                return None

        if sealed_blob.startswith("AEAD:"):
            return decrypt_secret_blob(master_secret_hex, sealed_blob[len("AEAD:"):])
        return None
