"""Comprehensive test suite for USB-Key v2."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest.mock import patch

from usbkey_core import ENROLL_HOLD_SECONDS, MAX_DEVICES
from usbkey_core.auth_providers import (
    BiometricProvider,
    ExternalKeyVault,
    build_oauth_authorize_url,
    generate_totp_code,
)
from usbkey_core.crypto import (
    decrypt_secret_blob,
    encrypt_secret_blob,
    generate_random_secret,
    hash_pin,
    verify_pin,
)
from usbkey_core.platform_usb import USBDevice
from usbkey_core.security import AttackType, HoldTimer, SecurityEngine, VerificationStatus
from usbkey_core.storage import ConfigStore


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestUSBKeyV2(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.config_dir = os.path.join(self.tmp.name, "cfg")
        self.store = ConfigStore(config_dir=self.config_dir)
        self.clock = FakeClock()
        self.engine = SecurityEngine(self.store, clock=self.clock)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_usb(self, idx: int) -> USBDevice:
        mount = os.path.join(self.tmp.name, f"usb_{idx}")
        os.makedirs(mount, exist_ok=True)
        return USBDevice(
            device_id=f"LINUX:SERIAL-{idx:04d}",
            model=f"SanDisk Ultra {idx}",
            mount_point=mount,
            serial=f"SERIAL-{idx:04d}",
        )

    def _completed_hold_timer(self) -> HoldTimer:
        timer = HoldTimer(required_seconds=ENROLL_HOLD_SECONDS, clock=self.clock)
        timer.press()
        self.clock.advance(ENROLL_HOLD_SECONDS)
        return timer

    def test_scrypt_pin_hash_and_verify(self) -> None:
        rec = hash_pin("849201")
        self.assertEqual(rec["algorithm"], "scrypt")
        self.assertTrue(verify_pin("849201", rec))
        self.assertFalse(verify_pin("849202", rec))
        self.assertFalse(verify_pin("", rec))

    def test_hold_timer_requires_continuous_15_seconds(self) -> None:
        timer = HoldTimer(required_seconds=15.0, clock=self.clock)
        timer.press()
        self.clock.advance(10.0)
        self.assertFalse(timer.is_complete())
        self.assertAlmostEqual(timer.elapsed(), 10.0)

        # Releasing early resets timer to 0
        timer.release()
        self.assertAlmostEqual(timer.elapsed(), 0.0)

        # Holding full 15s completes
        timer.press()
        self.clock.advance(15.0)
        self.assertTrue(timer.is_complete())

    def test_enroll_blocked_when_locked_allowed_when_unlocked(self) -> None:
        usb = self._make_usb(1)
        timer = self._completed_hold_timer()

        # Must fail when locked
        with self.assertRaises(PermissionError):
            self.engine.enroll_device(usb, is_unlocked=False, hold_timer=timer)

        # Must fail if Enter was not held for 15s
        short_timer = HoldTimer(required_seconds=15.0, clock=self.clock)
        short_timer.press()
        self.clock.advance(5.0)
        with self.assertRaises(PermissionError):
            self.engine.enroll_device(usb, is_unlocked=True, hold_timer=short_timer)

        # Succeeds when unlocked AND 15s hold complete
        rec = self.engine.enroll_device(usb, is_unlocked=True, hold_timer=timer)
        self.assertEqual(rec["device_id"], usb.device_id)
        self.assertEqual(rec["model"], usb.model)
        self.assertTrue(os.path.exists(usb.keyfile_path))

        # Verification succeeds
        res = self.engine.verify_device(usb)
        self.assertEqual(res.status, VerificationStatus.VALID)

    def test_max_10_devices_limit(self) -> None:
        for i in range(MAX_DEVICES):
            usb = self._make_usb(i)
            self.engine.enroll_device(usb, is_unlocked=True, hold_timer=self._completed_hold_timer())
        self.assertEqual(self.store.device_count(), 10)

        usb_11 = self._make_usb(11)
        allowed, reason = self.engine.can_enroll(usb_11, is_unlocked=True)
        self.assertFalse(allowed)
        self.assertIn("10", reason)
        with self.assertRaises(PermissionError):
            self.engine.enroll_device(usb_11, is_unlocked=True, hold_timer=self._completed_hold_timer())

    def test_attack_cloned_keyfile_auto_revokes_and_ignores(self) -> None:
        legit = self._make_usb(1)
        attacker = self._make_usb(2)
        self.engine.enroll_device(legit, is_unlocked=True, hold_timer=self._completed_hold_timer())

        # Attacker copies keyfile onto a different USB stick
        with open(legit.keyfile_path, "r", encoding="utf-8") as src:
            copied = src.read()
        with open(attacker.keyfile_path, "w", encoding="utf-8") as dst:
            dst.write(copied)

        res = self.engine.verify_device(attacker)
        self.assertEqual(res.status, VerificationStatus.ATTACK_DETECTED)
        self.assertEqual(res.attack_type, AttackType.KEYFILE_CLONED_OR_SPOOFED)
        self.assertTrue(self.store.is_revoked(attacker.device_id))

        # System now completely stops responding to the attacking device
        res2 = self.engine.verify_device(attacker)
        self.assertEqual(res2.status, VerificationStatus.REVOKED_IGNORED)
        self.assertTrue(self.engine.is_device_ignored(attacker.device_id))

        # Attacker cannot enroll even while unlocked
        allowed, _ = self.engine.can_enroll(attacker, is_unlocked=True)
        self.assertFalse(allowed)

    def test_attack_tampered_keyfile_removes_and_blocks_device(self) -> None:
        usb = self._make_usb(1)
        self.engine.enroll_device(usb, is_unlocked=True, hold_timer=self._completed_hold_timer())

        # Tamper with secret inside keyfile
        with open(usb.keyfile_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        data["secret"] = "00" * 32
        with open(usb.keyfile_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)

        res = self.engine.verify_device(usb)
        self.assertEqual(res.status, VerificationStatus.ATTACK_DETECTED)
        self.assertEqual(res.attack_type, AttackType.KEYFILE_TAMPERED)
        # Automatically removed from active devices and added to blocklist
        self.assertFalse(self.store.is_registered(usb.device_id))
        self.assertTrue(self.store.is_revoked(usb.device_id))
        # Stops responding on subsequent checks
        self.assertEqual(self.engine.verify_device(usb).status, VerificationStatus.REVOKED_IGNORED)

    def test_attack_pin_brute_force_backoff_and_auto_revoke(self) -> None:
        self.store.set_pin_record(hash_pin("123456"))
        usb = self._make_usb(1)
        self.engine.enroll_device(usb, is_unlocked=True, hold_timer=self._completed_hold_timer())

        for attempt in range(1, 5):
            ok, msg, attack = self.engine.check_pin_attempt(usb, "000000")
            self.assertFalse(ok)
            self.assertFalse(attack)
            # Immediate retry during backoff is rejected without advancing counter
            ok_fast, msg_fast, _ = self.engine.check_pin_attempt(usb, "123456")
            self.assertFalse(ok_fast)
            self.assertIn("Wait", msg_fast)
            self.clock.advance(60.0)

        # 5th failed attempt triggers attack auto-revocation
        ok, msg, attack = self.engine.check_pin_attempt(usb, "000000")
        self.assertFalse(ok)
        self.assertTrue(attack)
        self.assertFalse(self.store.is_registered(usb.device_id))
        self.assertTrue(self.store.is_revoked(usb.device_id))

    def test_external_keys_facebook_oauth_and_totp(self) -> None:
        url, state, verifier = build_oauth_authorize_url("facebook", client_id="1234567890")
        self.assertIn("facebook.com", url)
        self.assertIn("code_challenge_method=S256", url)
        self.assertTrue(len(state) > 10 and len(verifier) > 20)

        # RFC 6238 test vector (SHA1, secret="12345678901234567890", t=59 -> 287082)
        code = generate_totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", timestamp=59)
        self.assertEqual(code, "287082")

        vault = ExternalKeyVault(self.store)
        rec = vault.import_key("facebook", "personal-fb", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        revealed = vault.reveal_key(rec["key_id"])
        self.assertEqual(revealed, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")

        # Tampered ciphertext fails integrity check
        secret = generate_random_secret(32)
        blob = encrypt_secret_blob(secret, "top-secret-token")
        self.assertEqual(decrypt_secret_blob(secret, blob), "top-secret-token")
        self.assertIsNone(decrypt_secret_blob(secret, blob[:-2] + "AA"))

    def test_biometric_provider_dispatch_mocked(self) -> None:
        with patch("platform.system", return_value="Linux"), patch("shutil.which", return_value="/usr/bin/fprintd-verify"):
            methods = BiometricProvider.detect_available_methods()
            self.assertIn("linux_fingerprint (fprintd)", methods)

    def test_drive_only_allocation_odd_and_even(self) -> None:
        from usbkey_core.drive_storage import calculate_drive_allocation, initialize_drive_layout

        # Odd drive: 15 GB -> 3 GB install_data (from half), 12 GB store_data
        odd_mount = os.path.join(self.tmp.name, "odd_usb")
        os.makedirs(odd_mount, exist_ok=True)
        odd = calculate_drive_allocation(odd_mount, 15)
        self.assertEqual(odd.parity, "odd")
        self.assertEqual(odd.install_data_gb, 3.0)
        self.assertEqual(odd.store_data_gb, 12.0)
        odd_paths = initialize_drive_layout(odd)
        self.assertTrue(os.path.isdir(odd_paths["install_data"]))
        self.assertTrue(os.path.isdir(odd_paths["store_data"]))
        self.assertTrue(os.path.isfile(odd_paths["manifest"]))

        # Even drive: 16 GB -> 2 GB store_data, 7 GB keys, 7 GB backup_keys
        even_mount = os.path.join(self.tmp.name, "even_usb")
        os.makedirs(even_mount, exist_ok=True)
        even = calculate_drive_allocation(even_mount, 16)
        self.assertEqual(even.parity, "even")
        self.assertEqual(even.store_data_gb, 2.0)
        self.assertEqual(even.keys_gb, 7.0)
        self.assertEqual(even.backup_keys_gb, 7.0)
        even_paths = initialize_drive_layout(even)
        self.assertTrue(os.path.isdir(even_paths["store_data"]))
        self.assertTrue(os.path.isdir(even_paths["keys"]))
        self.assertTrue(os.path.isdir(even_paths["backup_keys"]))

        # Too-small drives rejected
        with self.assertRaises(ValueError):
            calculate_drive_allocation(odd_mount, 5)
        with self.assertRaises(ValueError):
            calculate_drive_allocation(even_mount, 2)

    def test_veracrypt_256_password_and_windows_hello_sealing(self) -> None:
        from usbkey_core.drive_storage import (
            VERACRYPT_PASSWORD_LENGTH,
            VeraCryptManager,
            generate_veracrypt_password,
        )
        from usbkey_core.windows_hello import WindowsHelloBridge

        pw = generate_veracrypt_password()
        self.assertEqual(len(pw), VERACRYPT_PASSWORD_LENGTH)
        self.assertEqual(len(pw), 256)

        vc = VeraCryptManager(veracrypt_bin="/usr/bin/veracrypt")
        with patch("platform.system", return_value="Windows"):
            cmd = vc.build_create_command(r"E:\USBKeyStorage\keys\keys.hc", 7.0, pw)
            self.assertIn("/create", cmd)
            self.assertIn(pw, cmd)

        # Reject non-256-char passwords
        with self.assertRaises(ValueError):
            vc.build_create_command("/tmp/test.hc", 2.0, "too-short")

        # Seal & unseal with Windows Hello bridge (AEAD on Linux)
        sealed = WindowsHelloBridge.seal_veracrypt_password(self.store.master_secret, pw)
        unsealed = WindowsHelloBridge.unseal_veracrypt_password(
            self.store.master_secret,
            sealed,
            require_hello=False,
        )
        self.assertEqual(unsealed, pw)


if __name__ == "__main__":
    unittest.main()
