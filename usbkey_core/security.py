"""Core security engine: verification, attack detection, auto-revocation, and 15s hold enrollment."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os
import time
from typing import Callable, List, Optional, Tuple

from . import ENROLL_HOLD_SECONDS
from .crypto import (
    build_keyfile_payload,
    compute_device_hmac,
    generate_random_secret,
    parse_keyfile_payload,
    verify_device_hmac,
    verify_pin,
)
from .platform_usb import USBDevice, hide_file_if_windows
from .storage import ConfigStore


class AttackType(str, Enum):
    BRUTE_FORCE_PIN = "BRUTE_FORCE_PIN"
    KEYFILE_TAMPERED = "KEYFILE_TAMPERED"
    KEYFILE_CLONED_OR_SPOOFED = "KEYFILE_CLONED_OR_SPOOFED"
    UNAUTHORIZED_ENROLL_WHILE_LOCKED = "UNAUTHORIZED_ENROLL_WHILE_LOCKED"
    RAPID_REPLAY_FLOOD = "RAPID_REPLAY_FLOOD"


class VerificationStatus(str, Enum):
    VALID = "VALID"
    UNREGISTERED = "UNREGISTERED"
    REVOKED_IGNORED = "REVOKED_IGNORED"
    ATTACK_DETECTED = "ATTACK_DETECTED"


@dataclass
class VerificationResult:
    status: VerificationStatus
    device: USBDevice
    reason: str = ""
    attack_type: Optional[AttackType] = None


class HoldTimer:
    """Tracks continuous key hold (default 15.0 seconds) for physical enrollment confirmation.

    If the key is released before `required_seconds`, the hold resets to 0.
    """

    def __init__(
        self,
        required_seconds: float = ENROLL_HOLD_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.required_seconds = float(required_seconds)
        self._clock = clock
        self._start_time: Optional[float] = None
        self._completed: bool = False

    def press(self) -> None:
        """Register key-down (idempotent for OS key-repeat events)."""
        if self._start_time is None and not self._completed:
            self._start_time = self._clock()

    def release(self) -> None:
        """Register key-up. Resets progress if 15s threshold wasn't reached."""
        if not self._completed:
            self._start_time = None

    def elapsed(self) -> float:
        if self._completed:
            return self.required_seconds
        if self._start_time is None:
            return 0.0
        elapsed = max(0.0, self._clock() - self._start_time)
        if elapsed >= self.required_seconds:
            self._completed = True
            return self.required_seconds
        return elapsed

    def is_complete(self) -> bool:
        return self.elapsed() >= self.required_seconds

    def remaining(self) -> float:
        return max(0.0, self.required_seconds - self.elapsed())

    def reset(self) -> None:
        self._start_time = None
        self._completed = False


class SecurityEngine:
    """Evaluates USB keys, enforces brute-force backoff, detects attacks, and manages enrollment."""

    def __init__(
        self,
        store: ConfigStore,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.store = store
        self._clock = clock
        self._failed_attempts: dict[str, int] = {}
        self._backoff_until: dict[str, float] = {}
        self._recent_events: dict[str, List[float]] = {}

    def is_device_ignored(self, device_id: str) -> bool:
        """Revoked devices are completely ignored; the system stops responding to them."""
        return self.store.is_revoked(device_id)

    def _trigger_attack_response(
        self,
        device: USBDevice,
        attack_type: AttackType,
        detail: str,
    ) -> VerificationResult:
        """Automatically remove and blocklist an attacking device and stop responding to it."""
        reason = f"{attack_type.value}: {detail}"
        self.store.revoke_device(device.device_id, device.model, reason)
        self._failed_attempts.pop(device.device_id, None)
        self._backoff_until.pop(device.device_id, None)
        return VerificationResult(
            status=VerificationStatus.ATTACK_DETECTED,
            device=device,
            reason=reason,
            attack_type=attack_type,
        )

    def _check_replay_flood(self, device_id: str, window_s: float = 10.0, max_hits: int = 12) -> bool:
        now = self._clock()
        history = [t for t in self._recent_events.get(device_id, []) if now - t <= window_s]
        history.append(now)
        self._recent_events[device_id] = history
        return len(history) > max_hits

    def verify_device(self, device: USBDevice) -> VerificationResult:
        """Verify a connected USB device against the local registry and keyfile HMAC."""
        # 1. Revoked devices get ZERO response (completely ignored).
        if self.store.is_revoked(device.device_id):
            return VerificationResult(
                status=VerificationStatus.REVOKED_IGNORED,
                device=device,
                reason="Device is revoked/blocklisted and ignored.",
            )

        keyfile_exists = os.path.exists(device.keyfile_path)
        registered = self.store.active_devices().get(device.device_id)

        # 2. Unregistered device: check if it carries a cloned/forged USB-Key file!
        if registered is None:
            if keyfile_exists:
                try:
                    with open(device.keyfile_path, "r", encoding="utf-8") as fh:
                        payload = parse_keyfile_payload(fh.read())
                except OSError:
                    payload = None
                if payload is not None:
                    # Someone copied a keyfile onto an unauthorized USB drive -> attack!
                    return self._trigger_attack_response(
                        device,
                        AttackType.KEYFILE_CLONED_OR_SPOOFED,
                        f"Unregistered USB carries keyfile claiming device_id={payload.get('device_id')}.",
                    )
            return VerificationResult(
                status=VerificationStatus.UNREGISTERED,
                device=device,
                reason="Device is not enrolled.",
            )

        # 3. Registered device: must have an intact, hardware-bound keyfile.
        if not keyfile_exists:
            return self._trigger_attack_response(
                device,
                AttackType.KEYFILE_TAMPERED,
                "Registered USB device is missing its keyfile.",
            )

        try:
            with open(device.keyfile_path, "r", encoding="utf-8") as fh:
                payload = parse_keyfile_payload(fh.read())
        except OSError as exc:
            return self._trigger_attack_response(
                device,
                AttackType.KEYFILE_TAMPERED,
                f"Unable to read keyfile: {exc}",
            )

        if payload is None:
            return self._trigger_attack_response(
                device,
                AttackType.KEYFILE_TAMPERED,
                "Keyfile format is corrupted or modified.",
            )

        if payload["device_id"] != device.device_id:
            return self._trigger_attack_response(
                device,
                AttackType.KEYFILE_CLONED_OR_SPOOFED,
                "Keyfile device_id does not match connected USB hardware ID.",
            )

        ok = verify_device_hmac(
            self.store.master_secret,
            device.device_id,
            device.model,
            payload["secret"],
            registered["hmac_digest"],
        )
        if not ok:
            return self._trigger_attack_response(
                device,
                AttackType.KEYFILE_TAMPERED,
                "Keyfile HMAC verification failed (possible cloning or tampering).",
            )

        self.store.touch_device(device.device_id)
        return VerificationResult(
            status=VerificationStatus.VALID,
            device=device,
            reason="Authenticated USB key.",
        )

    def scan_devices(self, connected: List[USBDevice]) -> Tuple[Optional[VerificationResult], List[VerificationResult]]:
        """Evaluate all connected USB devices.

        Returns (first_valid_result, all_results).
        """
        results: List[VerificationResult] = []
        valid_result: Optional[VerificationResult] = None
        for dev in connected:
            res = self.verify_device(dev)
            results.append(res)
            if res.status == VerificationStatus.VALID and valid_result is None:
                valid_result = res
        return valid_result, results

    def check_quorum(
        self,
        connected: List[USBDevice],
        required: Optional[int] = None,
    ) -> Tuple[bool, List[VerificationResult], List[VerificationResult]]:
        """Evaluate M-of-N High-Security Quorum (e.g., 2 distinct authorized USB keys plugged in).

        Returns (quorum_met, valid_results, all_results).
        """
        needed = required if required is not None else self.store.quorum_required
        _first, all_results = self.scan_devices(connected)
        seen_valid_ids = set()
        valid_results: List[VerificationResult] = []
        for res in all_results:
            if res.status == VerificationStatus.VALID and res.device.device_id not in seen_valid_ids:
                seen_valid_ids.add(res.device.device_id)
                valid_results.append(res)
        return len(valid_results) >= needed, valid_results, all_results

    def check_pin_attempt(self, device: USBDevice, pin: str) -> Tuple[bool, str, bool]:
        """Verify a PIN attempt with exponential backoff and brute-force auto-revocation.

        Returns (success, message, attack_triggered).
        """
        if self.store.is_revoked(device.device_id):
            return False, "Device is revoked and ignored.", True

        now = self._clock()
        wait_until = self._backoff_until.get(device.device_id, 0.0)
        if now < wait_until:
            remaining = int(wait_until - now) + 1
            return False, f"Too many failed attempts. Wait {remaining}s.", False

        pin_record = self.store.data.get("pin")
        if not pin_record:
            return False, "No PIN configured. Run config.py first.", False

        if verify_pin(pin, pin_record):
            self._failed_attempts.pop(device.device_id, None)
            self._backoff_until.pop(device.device_id, None)
            self.store.log_event("UNLOCK_PIN_SUCCESS", device_id=device.device_id)
            self.store.save()
            return True, "PIN verified.", False

        # Wrong PIN -> increment counter and apply backoff or revoke on attack threshold
        attempts = self._failed_attempts.get(device.device_id, 0) + 1
        self._failed_attempts[device.device_id] = attempts
        max_attempts = int(self.store.data.get("max_failed_attempts", 5))

        if attempts >= max_attempts:
            self._trigger_attack_response(
                device,
                AttackType.BRUTE_FORCE_PIN,
                f"{attempts} consecutive failed PIN attempts.",
            )
            return False, "Attack detected (PIN brute force). Device automatically removed and blocked.", True

        delay = min(30.0, float(2 ** attempts))
        self._backoff_until[device.device_id] = now + delay
        self.store.log_event("UNLOCK_PIN_FAILED", device_id=device.device_id, attempt=attempts)
        self.store.save()
        return False, f"Wrong PIN ({attempts}/{max_attempts}). Backoff {int(delay)}s.", False

    def can_enroll(self, device: USBDevice, is_unlocked: bool) -> Tuple[bool, str]:
        """Check whether a plugged-in USB device is eligible for enrollment."""
        if self.store.is_revoked(device.device_id):
            return False, "Device is permanently revoked and ignored."
        if not is_unlocked:
            # Attempting enrollment while locked is suspicious; log and block.
            self.store.log_event(
                "ENROLL_BLOCKED_WHILE_LOCKED",
                device_id=device.device_id,
                model=device.model,
            )
            self.store.save()
            return False, "Enrollment is only allowed when the system is unlocked."
        if self.store.is_registered(device.device_id):
            return False, "Device is already registered."
        if self.store.device_count() >= self.store.max_devices:
            return False, f"Maximum limit of {self.store.max_devices} devices reached."
        return True, "Eligible for enrollment."

    def enroll_device(
        self,
        device: USBDevice,
        is_unlocked: bool,
        hold_timer: Optional[HoldTimer] = None,
        require_hold: bool = True,
        label: str = "",
        auth_methods: Optional[List[str]] = None,
    ) -> dict:
        """Enroll a USB device (requires unlocked state and 15-second Enter hold by default)."""
        allowed, reason = self.can_enroll(device, is_unlocked=is_unlocked)
        if not allowed:
            raise PermissionError(reason)

        if require_hold:
            if hold_timer is None or not hold_timer.is_complete():
                remaining = hold_timer.remaining() if hold_timer else ENROLL_HOLD_SECONDS
                raise PermissionError(
                    f"Must hold Enter continuously for {ENROLL_HOLD_SECONDS:.0f}s to enroll "
                    f"({remaining:.1f}s remaining)."
                )

        secret_hex = generate_random_secret(32)
        hmac_digest = compute_device_hmac(
            self.store.master_secret,
            device.device_id,
            device.model,
            secret_hex,
        )
        payload = build_keyfile_payload(device.device_id, device.model, secret_hex)

        if os.path.exists(device.keyfile_path):
            try:
                os.remove(device.keyfile_path)
            except OSError:
                pass
        with open(device.keyfile_path, "w", encoding="utf-8") as fh:
            fh.write(payload)
        hide_file_if_windows(device.keyfile_path)

        return self.store.add_device(
            device_id=device.device_id,
            model=device.model,
            hmac_digest=hmac_digest,
            label=label or device.model,
            auth_methods=auth_methods or ["pin"],
        )
