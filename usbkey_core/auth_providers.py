"""Authentication providers: OS Biometrics (Fingerprint / Face ID) and External Keys (Facebook, Google, GitHub, TOTP)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import platform
import secrets
import shutil
import struct
import subprocess
import time
import urllib.parse
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .crypto import decrypt_secret_blob, encrypt_secret_blob
from .storage import ConfigStore


@dataclass
class BiometricResult:
    success: bool
    method: str
    message: str


class BiometricProvider:
    """Cross-platform OS biometric verification (Windows Hello, macOS Touch ID, Linux fprintd)."""

    @staticmethod
    def detect_available_methods() -> List[str]:
        system = platform.system().lower()
        if system == "windows":
            if shutil.which("powershell") or shutil.which("pwsh"):
                return ["windows_hello (fingerprint/face_id/pin)"]
        elif system == "darwin":
            if shutil.which("swift"):
                return ["macos_touch_id"]
        elif system == "linux":
            methods = []
            if shutil.which("fprintd-verify"):
                methods.append("linux_fingerprint (fprintd)")
            if shutil.which("pkexec"):
                methods.append("linux_polkit")
            return methods
        return []

    @staticmethod
    def verify(reason: str = "Verify your identity to unlock USB-Key") -> BiometricResult:
        system = platform.system().lower()
        if system == "windows":
            return BiometricProvider._verify_windows_hello(reason)
        if system == "darwin":
            return BiometricProvider._verify_macos_touch_id(reason)
        if system == "linux":
            return BiometricProvider._verify_linux_fprintd()
        return BiometricResult(False, "unsupported", f"Biometrics not supported on {system}.")

    @staticmethod
    def _verify_windows_hello(reason: str) -> BiometricResult:
        shell = shutil.which("powershell") or shutil.which("pwsh")
        if not shell:
            return BiometricResult(False, "windows_hello", "PowerShell not available.")
        safe_reason = reason.replace("'", "''")
        ps_script = (
            "Add-Type -AssemblyName System.Runtime.WindowsRuntime; "
            "$null = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]; "
            "$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | "
            "Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and "
            "$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; "
            "Function Await($WinRtTask, $ResultType) { "
            "$asTask = $asTaskGeneric.MakeGenericMethod($ResultType); "
            "$netTask = $asTask.Invoke($null, @($WinRtTask)); $netTask.Wait(-1) | Out-Null; $netTask.Result }; "
            f"$op = [Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync('{safe_reason}'); "
            "$res = Await $op ([Windows.Security.Credentials.UI.UserConsentVerificationResult]); "
            "Write-Output $res.ToString()"
        )
        try:
            proc = subprocess.run(
                [shell, "-NoProfile", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            out = (proc.stdout or "").strip()
            if out == "Verified":
                return BiometricResult(True, "windows_hello", "Windows Hello verified (Fingerprint/Face ID).")
            return BiometricResult(False, "windows_hello", f"Windows Hello result: {out or proc.stderr.strip()}")
        except Exception as exc:
            return BiometricResult(False, "windows_hello", f"Windows Hello error: {exc}")

    @staticmethod
    def _verify_macos_touch_id(reason: str) -> BiometricResult:
        swift = shutil.which("swift")
        if not swift:
            return BiometricResult(False, "macos_touch_id", "Swift runtime not found.")
        safe_reason = reason.replace('"', '\\"')
        swift_code = f"""
import Foundation
import LocalAuthentication
let ctx = LAContext()
let sem = DispatchSemaphore(value: 0)
var ok = false
var errMsg = "Biometrics unavailable"
var error: NSError?
if ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {{
    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "{safe_reason}") {{ success, evalErr in
        ok = success
        if let e = evalErr {{ errMsg = e.localizedDescription }}
        sem.signal()
    }}
    _ = sem.wait(timeout: .now() + 60)
}} else if let e = error {{
    errMsg = e.localizedDescription
}}
print(ok ? "VERIFIED" : "FAILED:\\(errMsg)")
"""
        try:
            proc = subprocess.run(
                [swift, "-"],
                input=swift_code,
                capture_output=True,
                text=True,
                timeout=65,
                check=False,
            )
            out = (proc.stdout or "").strip()
            if out == "VERIFIED":
                return BiometricResult(True, "macos_touch_id", "Touch ID / Biometrics verified.")
            return BiometricResult(False, "macos_touch_id", out or proc.stderr.strip())
        except Exception as exc:
            return BiometricResult(False, "macos_touch_id", f"Touch ID error: {exc}")

    @staticmethod
    def _verify_linux_fprintd() -> BiometricResult:
        fprintd = shutil.which("fprintd-verify")
        if not fprintd:
            return BiometricResult(False, "linux_fingerprint", "fprintd-verify is not installed.")
        try:
            proc = subprocess.run(
                [fprintd],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            combined = f"{proc.stdout}\n{proc.stderr}"
            if proc.returncode == 0 and "verify-match" in combined.lower():
                return BiometricResult(True, "linux_fingerprint", "Fingerprint verified via fprintd.")
            return BiometricResult(False, "linux_fingerprint", combined.strip() or "Fingerprint did not match.")
        except Exception as exc:
            return BiometricResult(False, "linux_fingerprint", f"fprintd error: {exc}")


# Supported external key / OAuth2 / TOTP providers
OAUTH_PROVIDERS: Dict[str, Dict[str, str]] = {
    "facebook": {
        "name": "Facebook",
        "auth_url": "https://www.facebook.com/v19.0/dialog/oauth",
        "scope": "public_profile",
    },
    "google": {
        "name": "Google",
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "scope": "openid email",
    },
    "github": {
        "name": "GitHub",
        "auth_url": "https://github.com/login/oauth/authorize",
        "scope": "read:user",
    },
}


def generate_pkce_pair() -> Tuple[str, str]:
    """Generate (code_verifier, code_challenge) for OAuth 2.0 PKCE."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_oauth_authorize_url(
    provider: str,
    client_id: str,
    redirect_uri: str = "http://localhost:8765/callback",
) -> Tuple[str, str, str]:
    """Build an OAuth2 PKCE authorization URL for Facebook, Google, or GitHub.

    Returns (authorize_url, state, code_verifier).
    """
    key = provider.lower().strip()
    if key not in OAUTH_PROVIDERS:
        raise ValueError(f"Unsupported provider '{provider}'. Choose from: {', '.join(OAUTH_PROVIDERS)}")
    spec = OAUTH_PROVIDERS[key]
    state = secrets.token_urlsafe(16)
    verifier, challenge = generate_pkce_pair()
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": spec["scope"],
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    url = f"{spec['auth_url']}?{urllib.parse.urlencode(params)}"
    return url, state, verifier


def generate_totp_code(secret_base32: str, timestamp: Optional[float] = None, period: int = 30, digits: int = 6) -> str:
    """Generate a standard RFC 6238 TOTP code (for Facebook/Google/GitHub 2FA keys stored on USB-Key)."""
    normalized = secret_base32.replace(" ", "").upper()
    padding = (-len(normalized)) % 8
    key = base64.b32decode(normalized + ("=" * padding))
    counter = int((timestamp if timestamp is not None else time.time()) // period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


class ExternalKeyVault:
    """Stores and retrieves encrypted external keys (Facebook, Google, GitHub, TOTP, custom tokens)."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def import_key(
        self,
        provider: str,
        account_label: str,
        secret_material: str,
        device_id: Optional[str] = None,
    ) -> Dict[str, str]:
        if not secret_material.strip():
            raise ValueError("Secret material cannot be empty.")
        if device_id and self.store.is_revoked(device_id):
            raise PermissionError("Cannot bind external key to a revoked USB device.")
        key_id = f"{provider.lower().strip()}:{secrets.token_hex(6)}"
        encrypted = encrypt_secret_blob(self.store.master_secret, secret_material.strip())
        return self.store.add_external_key(
            key_id=key_id,
            provider=provider.lower().strip(),
            account_label=account_label.strip() or provider,
            encrypted_secret=encrypted,
            device_id=device_id,
        )

    def reveal_key(self, key_id: str) -> Optional[str]:
        record = self.store.data.get("external_keys", {}).get(key_id)
        if not record:
            return None
        return decrypt_secret_blob(self.store.master_secret, record["encrypted_secret"])

    def list_keys(self) -> List[Dict[str, str]]:
        return list(self.store.data.get("external_keys", {}).values())
