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

        # Tamper with secret inside keyfile (remove first so Windows HIDDEN attribute doesn't block open('w'))
        with open(usb.keyfile_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        data["secret"] = "00" * 32
        os.remove(usb.keyfile_path)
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

    def test_automount_and_force_dismount(self) -> None:
        from unittest.mock import MagicMock
        from usbkey_core.automount import AutoMountManager
        from usbkey_core.drive_storage import (
            VeraCryptManager,
            calculate_drive_allocation,
            generate_veracrypt_password,
            initialize_drive_layout,
        )
        from usbkey_core.windows_hello import WindowsHelloBridge

        mount = os.path.join(self.tmp.name, "vc_usb")
        os.makedirs(mount, exist_ok=True)
        alloc = calculate_drive_allocation(mount, 16)
        paths = initialize_drive_layout(alloc)
        vol_file = os.path.join(paths["keys"], "keys.hc")
        with open(vol_file, "wb") as fh:
            fh.write(b"dummy-container")

        pw = generate_veracrypt_password()
        sealed = WindowsHelloBridge.seal_veracrypt_password(self.store.master_secret, pw)
        self.store.set_drive_storage("DEV-1", alloc.to_dict(), sealed, {"keys": vol_file})

        vc = MagicMock(spec=VeraCryptManager)
        vc.is_available.return_value = True
        vc.mount_volume.return_value = MagicMock(returncode=0, stdout="", stderr="")
        vc.dismount_volume.return_value = MagicMock(returncode=0, stdout="", stderr="")

        mgr = AutoMountManager(self.store, vc_manager=vc)
        ok, targets, _msg = mgr.mount_device_volumes("DEV-1", require_hello=False)
        self.assertTrue(ok)
        self.assertEqual(len(targets), 1)
        vc.mount_volume.assert_called_once()

        dismounted = mgr.force_dismount_all(reason="attack")
        self.assertEqual(len(dismounted), 1)
        vc.dismount_volume.assert_called_once()

    def test_recovery_backup_sync_and_html_sheet(self) -> None:
        from usbkey_core.drive_storage import calculate_drive_allocation, initialize_drive_layout
        from usbkey_core.recovery import RecoveryManager

        mount = os.path.join(self.tmp.name, "even_rec_usb")
        os.makedirs(mount, exist_ok=True)
        alloc = calculate_drive_allocation(mount, 16)
        paths = initialize_drive_layout(alloc)
        with open(os.path.join(paths["keys"], "vault.key"), "w", encoding="utf-8") as fh:
            fh.write("encrypted-key-data")

        rec = RecoveryManager(self.store)
        count, manifest_path = rec.sync_keys_to_backup(mount)
        self.assertEqual(count, 1)
        self.assertTrue(os.path.isfile(manifest_path))
        self.assertTrue(os.path.isfile(os.path.join(paths["backup_keys"], "vault.key")))

        code = rec.create_recovery_code()
        self.assertTrue(rec.verify_recovery_code(code))
        self.assertFalse(rec.verify_recovery_code("00000000-00000000"))

        sheet = rec.export_recovery_sheet(code, os.path.join(self.tmp.name, "recovery.html"))
        self.assertTrue(os.path.isfile(sheet))
        with open(sheet, "r", encoding="utf-8") as fh:
            self.assertIn(code, fh.read())

    def test_passkeys_alerts_and_hardening(self) -> None:
        from usbkey_core.alerts import AlertDispatcher
        from usbkey_core.fido_ssh import PasskeyManager
        from usbkey_core.hardening import (
            DuressPinManager,
            InactivityWatchdog,
            build_windows_service_commands,
        )

        # Passkeys with monotonic sign counter
        pm = PasskeyManager(self.store)
        cred = pm.register_passkey("github.com", "alice", "LINUX:DEV-1")
        sig1 = pm.sign_challenge(cred["credential_id"], "nonce-1", "LINUX:DEV-1")
        sig2 = pm.sign_challenge(cred["credential_id"], "nonce-2", "LINUX:DEV-1")
        self.assertEqual(sig1["sign_count"], 1)
        self.assertEqual(sig2["sign_count"], 2)
        self.assertNotEqual(sig1["signature"], sig2["signature"])

        # Duress PIN & Inactivity Watchdog
        duress = DuressPinManager(self.store)
        duress.set_duress_pin("999888")
        self.assertTrue(duress.is_duress_pin("999888"))
        self.assertFalse(duress.is_duress_pin("123456"))

        wd = InactivityWatchdog(timeout_seconds=300.0, idle_provider=lambda: 305.0)
        self.assertTrue(wd.should_lock())
        wd_off = InactivityWatchdog(timeout_seconds=0.0, idle_provider=lambda: 9999.0)
        self.assertFalse(wd_off.should_lock())

        # Windows Service commands
        cmds = build_windows_service_commands(r"C:\Program Files\USB-Key\USB-Key.exe")
        self.assertEqual(cmds[0][0], "sc.exe")
        self.assertEqual(cmds[0][1], "create")

        # Intrusion alert webhook dispatch (mocked HTTP)
        dispatcher = AlertDispatcher(self.store)
        dispatcher.configure(webhook_url="https://example.invalid/webhook", desktop_notifications=False)
        with patch("usbkey_core.alerts.post_webhook", return_value=True) as mock_post:
            dispatcher.dispatch_intrusion_alert("Attack", "Tampered keyfile", device_id="DEV-1", async_send=False)
            mock_post.assert_called_once()

    def test_password_vault_and_file_locker(self) -> None:
        from usbkey_core.vault_locker import FileLocker, PasswordVault

        store_data = os.path.join(self.tmp.name, "usb_store_data")
        vault = PasswordVault(store_data, self.store.master_secret)
        rec = vault.add_entry("facebook.com", "user@example.com", "S3cur3P@ss!", notes="2FA on USB")
        loaded = vault.get_entry(rec["entry_id"])
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["password"], "S3cur3P@ss!")
        self.assertEqual(loaded["notes"], "2FA on USB")

        # File Locker encrypt & decrypt + tamper rejection
        src = os.path.join(self.tmp.name, "secret_doc.txt")
        with open(src, "wb") as fh:
            fh.write(b"Confidential document payload 1234567890")
        locker = FileLocker(store_data, self.store.master_secret)
        enc_path = locker.encrypt_file(src)
        self.assertTrue(enc_path.startswith(os.path.join(store_data, "locker")))

        dec_path = os.path.join(self.tmp.name, "restored_doc.txt")
        locker.decrypt_file(enc_path, dec_path)
        with open(dec_path, "rb") as fh:
            self.assertEqual(fh.read(), b"Confidential document payload 1234567890")

        # Tamper last byte -> decryption must reject
        with open(enc_path, "rb") as fh:
            raw = bytearray(fh.read())
        raw[-1] ^= 0xFF
        with open(enc_path, "wb") as fh:
            fh.write(raw)
        with self.assertRaises(ValueError):
            locker.decrypt_file(enc_path, dec_path)

    def test_i18n_portable_quorum_and_updater(self) -> None:
        from usbkey_core.i18n import Translator
        from usbkey_core.updater import (
            check_app_update,
            compute_sha256,
            parse_semver,
            pick_veracrypt_asset_for_os,
            verify_file_sha256,
        )

        # EN/VI Translator
        tr = Translator("en")
        self.assertIn("Dashboard", tr.t("app_title"))
        tr.toggle()
        self.assertEqual(tr.lang, "vi")
        self.assertIn("Bảng Điều Khiển", tr.t("app_title"))

        # Portable zero-trace mode stores config strictly inside USB drive
        usb_drive = os.path.join(self.tmp.name, "portable_usb")
        os.makedirs(usb_drive, exist_ok=True)
        pstore = ConfigStore(portable_drive=usb_drive)
        self.assertTrue(pstore.portable_mode)
        self.assertTrue(pstore.config_path.startswith(os.path.join(usb_drive, "USBKeyStorage", ".portable_config")))

        # M-of-N Quorum (2-of-N requires 2 valid USB keys simultaneously)
        usb1 = self._make_usb(10)
        usb2 = self._make_usb(11)
        self.engine.enroll_device(usb1, is_unlocked=True, hold_timer=self._completed_hold_timer())
        self.engine.enroll_device(usb2, is_unlocked=True, hold_timer=self._completed_hold_timer())
        self.store.set_quorum_required(2)

        met_one, valid_one, _ = self.engine.check_quorum([usb1])
        self.assertFalse(met_one)
        self.assertEqual(len(valid_one), 1)

        met_two, valid_two, _ = self.engine.check_quorum([usb1, usb2])
        self.assertTrue(met_two)
        self.assertEqual(len(valid_two), 2)

        # Auto-Updater semver, VeraCrypt asset picker & SHA-256 verification
        self.assertGreater(parse_semver("v2.3.0"), parse_semver("2.2.0"))
        with patch(
            "usbkey_core.updater.fetch_latest_github_release",
            return_value={"tag_name": "v2.5.0", "html_url": "https://github.com/Mynameisminh93/USB-Key-v2/releases", "assets": []},
        ):
            info = check_app_update(current_version="2.2.0")
            self.assertTrue(info.update_available)
            self.assertEqual(info.tag_name, "v2.5.0")

        asset = pick_veracrypt_asset_for_os(
            [{"name": "VeraCrypt_Setup_x64_1.26.14.exe"}, {"name": "VeraCrypt_1.26.14.dmg"}],
            system="Windows",
        )
        self.assertEqual(asset["name"], "VeraCrypt_Setup_x64_1.26.14.exe")

        sample = os.path.join(self.tmp.name, "bin.dat")
        with open(sample, "wb") as fh:
            fh.write(b"veracrypt-binary-test")
        digest = compute_sha256(sample)
        self.assertTrue(verify_file_sha256(sample, digest))
        self.assertFalse(verify_file_sha256(sample, "0" * 64))

    def test_v23_browser_bridge_seeds_wipe_cloud_and_health(self) -> None:
        import io
        from usbkey_core.browser_bridge import (
            BrowserBridgeHandler,
            build_native_host_manifest,
            encode_native_message,
            read_native_message,
        )
        from usbkey_core.cloud_backup import CloudBackupManager
        from usbkey_core.drive_health import inspect_drive_health
        from usbkey_core.drive_storage import calculate_drive_allocation
        from usbkey_core.panic_wipe import PanicWipeManager
        from usbkey_core.seed_notes import SeedAndNotesVault, mask_seed_phrase

        # 1. Browser Native Messaging framing & credential lookup
        encoded = encode_native_message({"action": "ping"})
        decoded = read_native_message(io.BytesIO(encoded))
        self.assertEqual(decoded, {"action": "ping"})

        store_data = os.path.join(self.tmp.name, "bridge_data")
        handler = BrowserBridgeHandler(self.store, store_data_dir=store_data)
        self.assertTrue(handler.handle({"action": "ping"})["ok"])
        handler.pw_vault.add_entry("github.com", "dev", "MySecret123")
        listed = handler.handle({"action": "list_credentials", "domain": "github.com"})
        self.assertEqual(len(listed["credentials"]), 1)
        manifest = build_native_host_manifest("/usr/bin/usbkey", browser="firefox")
        self.assertIn("allowed_extensions", manifest)

        # 2. Crypto Seed Phrase & Private Notes Vault
        sn = SeedAndNotesVault(store_data, self.store.master_secret)
        phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident"
        self.assertTrue(mask_seed_phrase(phrase).startswith("abandon ••••"))
        srec = sn.add_seed_phrase("Ledger Main", phrase, chain="BTC/ETH")
        self.assertEqual(sn.reveal_item(srec["item_id"]), phrase)
        with self.assertRaises(ValueError):
            sn.add_seed_phrase("Bad Wallet", "only three words")

        # 3. Panic Wipe / Secure Shred
        usb = self._make_usb(20)
        self.engine.enroll_device(usb, is_unlocked=True, hold_timer=self._completed_hold_timer())
        wipe = PanicWipeManager(self.store)
        wipe.set_wipe_pin("777666")
        self.assertTrue(wipe.is_wipe_pin("777666"))
        wipe.set_attack_wipe_threshold(2)
        self.assertFalse(wipe.record_attack_and_check_wipe())
        self.assertTrue(wipe.record_attack_and_check_wipe())
        shredded = wipe.execute_panic_wipe(usb.mount_point, reason="test_wipe")
        self.assertTrue(len(shredded) >= 1)
        self.assertFalse(os.path.exists(usb.keyfile_path))

        # 4. Zero-Knowledge Cloud Backup Export & Restore
        src_backup = os.path.join(self.tmp.name, "zk_src")
        os.makedirs(src_backup, exist_ok=True)
        with open(os.path.join(src_backup, "key1.dat"), "wb") as fh:
            fh.write(b"super-secret-key-material")
        cb = CloudBackupManager(self.store)
        blob = cb.create_encrypted_snapshot(src_backup)
        dst_backup = os.path.join(self.tmp.name, "zk_dst")
        restored_count = cb.restore_encrypted_snapshot(blob, dst_backup)
        self.assertEqual(restored_count, 1)
        with open(os.path.join(dst_backup, "key1.dat"), "rb") as fh:
            self.assertEqual(fh.read(), b"super-secret-key-material")

        # 5. USB Drive Health & Write/Read Integrity Probe
        health_dir = os.path.join(self.tmp.name, "health_usb")
        os.makedirs(health_dir, exist_ok=True)
        report = inspect_drive_health(health_dir, probe_bytes=4096)
        self.assertTrue(report.write_read_verified)
        self.assertIn(report.status, ("OK", "WARNING"))
        # Unrealistically huge expected allocation triggers counterfeit/capacity warning
        huge_alloc = calculate_drive_allocation(health_dir, 999999)
        warn_report = inspect_drive_health(health_dir, expected_allocation=huge_alloc, probe_bytes=1024)
        self.assertTrue(any("Reported capacity" in w for w in warn_report.warnings))

    def test_v24_host_devices_10_limit_and_attack_revocation(self) -> None:
        from usbkey_core.host_devices import HostDeviceRegistry, HostIdentity

        usb_root = os.path.join(self.tmp.name, "single_usb_10_pcs")
        os.makedirs(usb_root, exist_ok=True)
        reg = HostDeviceRegistry(usb_root, max_hosts=10)

        # Cannot enroll a PC while locked
        pc0 = HostIdentity("HOST-000", "pc0", "Dell XPS 15", "Windows")
        with self.assertRaises(PermissionError):
            reg.enroll_host(pc0, is_unlocked=False, hold_timer=self._completed_hold_timer())

        # Enroll 10 distinct host PCs using 15-second Enter hold while unlocked
        for i in range(10):
            pc = HostIdentity(f"HOST-{i:03d}", f"pc-{i}", f"ThinkPad X1 Gen {i}", "Windows")
            reg.enroll_host(pc, is_unlocked=True, hold_timer=self._completed_hold_timer())
        self.assertEqual(reg.host_count(), 10)

        # 11th PC is rejected
        pc11 = HostIdentity("HOST-011", "pc-11", "MacBook Pro", "Darwin")
        with self.assertRaises(PermissionError):
            reg.enroll_host(pc11, is_unlocked=True, hold_timer=self._completed_hold_timer())

        # Attack on pc-3 auto-revokes it and stops responding to it permanently
        victim = HostIdentity("HOST-003", "pc-3", "ThinkPad X1 Gen 3", "Windows")
        reg.revoke_host_on_attack(victim, "BRUTE_FORCE_PIN")
        self.assertFalse(reg.is_authorized("HOST-003"))
        self.assertFalse(reg.should_respond_to_host("HOST-003"))
        self.assertEqual(reg.host_count(), 9)

    def test_v24_shamir_stego_audit_folder_and_badusb(self) -> None:
        from usbkey_core.audit_chain import HashChainedAuditLog
        from usbkey_core.badusb_guard import BadUSBGuard, USBFingerprint
        from usbkey_core.folder_guard import FolderGuard
        from usbkey_core.shamir import combine_shares, split_secret
        from usbkey_core.stego import create_minimal_png, embed_key_in_png, extract_key_from_png

        # 1. Shamir's Secret Sharing (3-of-5)
        secret = b"USB-KEY-MASTER-RECOVERY-256BIT-SECRET!"
        shares = split_secret(secret, threshold=3, total_shares=5)
        self.assertEqual(len(shares), 5)
        # Any 3 shares reconstruct the exact secret
        self.assertEqual(combine_shares([shares[0], shares[2], shares[4]]), secret)
        self.assertEqual(combine_shares([shares[1], shares[3], shares[4]]), secret)
        # 2 shares cannot reconstruct the secret
        self.assertNotEqual(combine_shares([shares[0], shares[1]]), secret)

        # 2. PNG Steganography Keyfile Mode
        cover = os.path.join(self.tmp.name, "vacation.png")
        stego = os.path.join(self.tmp.name, "vacation_key.png")
        with open(cover, "wb") as fh:
            fh.write(create_minimal_png())
        payload = '{"magic":"USBKEY-V2","secret":"abc123"}'
        embed_key_in_png(cover, stego, self.store.master_secret, payload)
        self.assertEqual(extract_key_from_png(stego, self.store.master_secret), payload)
        # Wrong master key cannot extract
        self.assertIsNone(extract_key_from_png(stego, generate_random_secret(32)))

        # 3. Tamper-Evident Hash-Chained Audit Log + CSV/HTML export
        log = HashChainedAuditLog(os.path.join(self.tmp.name, "audit.json"))
        log.append("UNLOCK_SUCCESS", host="HOST-001")
        log.append("VERACRYPT_MOUNTED", targets=["X:"])
        ok, _ = log.verify_chain()
        self.assertTrue(ok)
        csv_path = log.export_csv(os.path.join(self.tmp.name, "audit.csv"))
        html_path = log.export_html(os.path.join(self.tmp.name, "audit.html"))
        self.assertTrue(os.path.isfile(csv_path) and os.path.isfile(html_path))
        # Tamper entry #0 -> verify_chain MUST detect it
        entries = log.load_entries()
        entries[0]["event"] = "TAMPERED_EVENT"
        with open(log.log_path, "w", encoding="utf-8") as fh:
            json.dump(entries, fh)
        ok_after, _ = log.verify_chain()
        self.assertFalse(ok_after)

        # 4. Auto-Encrypt & Auto-Decrypt Selected PC Folders
        priv_dir = os.path.join(self.tmp.name, "private_docs")
        os.makedirs(priv_dir, exist_ok=True)
        doc_path = os.path.join(priv_dir, "taxes.txt")
        with open(doc_path, "wb") as fh:
            fh.write(b"Top secret tax record")
        fg = FolderGuard(self.store.master_secret)
        n_enc, _ = fg.lock_folder(priv_dir)
        self.assertEqual(n_enc, 1)
        self.assertFalse(os.path.exists(doc_path))
        self.assertTrue(os.path.exists(doc_path + ".usbkey_enc"))
        n_dec, _ = fg.unlock_folder(priv_dir)
        self.assertEqual(n_dec, 1)
        with open(doc_path, "rb") as fh:
            self.assertEqual(fh.read(), b"Top secret tax record")

        # 5. BadUSB & Rogue Device Guard
        guard = BadUSBGuard(self.store)
        kb = USBFingerprint("046d", "c52b", "Logitech Receiver")
        rogue = USBFingerprint("1337", "dead", "Rubber Ducky HID")
        guard.snapshot_trusted_baseline([kb])
        self.assertEqual(guard.detect_rogue_devices([kb], is_locked=True), [])
        detected = guard.detect_rogue_devices([kb, rogue], is_locked=True)
        self.assertEqual(len(detected), 1)
        self.assertEqual(detected[0].vid_pid, "1337:dead")

    def test_v25_cloner_audit_deadman_signer_and_cli(self) -> None:
        from datetime import datetime, timedelta, timezone
        from usbkey_cli import run_cli
        from usbkey_core.deadman import DeadManSwitch
        from usbkey_core.drive_storage import calculate_drive_allocation, initialize_drive_layout
        from usbkey_core.file_signer import sign_file, verify_file_signature
        from usbkey_core.password_audit import audit_password_vault
        from usbkey_core.usb_cloner import USBCloner
        from usbkey_core.vault_locker import PasswordVault

        # 1. Encrypted USB-to-USB Backup Cloning (with rebound hardware HMAC)
        src_usb = self._make_usb(30)
        dst_usb = self._make_usb(31)
        self.engine.enroll_device(src_usb, is_unlocked=True, hold_timer=self._completed_hold_timer())
        initialize_drive_layout(calculate_drive_allocation(src_usb.mount_point, 16))
        cloner = USBCloner(self.store)
        copied, checksums = cloner.clone_to_backup_usb(src_usb, dst_usb)
        self.assertGreaterEqual(copied, 1)
        self.assertIn("storage_layout.json", checksums)
        # Backup USB verifies cleanly on its own hardware ID (not flagged as cloned attack!)
        self.assertEqual(self.engine.verify_device(dst_usb).status, VerificationStatus.VALID)

        # 2. Password Strength, Reuse & Entropy Auditor
        pv = PasswordVault(os.path.join(self.tmp.name, "audit_vault"), self.store.master_secret)
        pv.add_entry("site-a.com", "u1", "password")       # weak
        pv.add_entry("site-b.com", "u2", "ReusedStr0ng!99")
        pv.add_entry("site-c.com", "u3", "ReusedStr0ng!99")  # reused
        report = audit_password_vault(pv)
        self.assertIn("site-a.com", report.weak_sites)
        self.assertIn("site-b.com", report.reused_sites)
        self.assertLess(report.score, 100)

        # 3. Dead Man's Switch
        dm = DeadManSwitch(self.store)
        dm.configure(max_days_without_checkin=30)
        t0 = datetime.now(timezone.utc)
        dm.checkin(now=t0)
        trig_early, _ = dm.evaluate(now=t0 + timedelta(days=10))
        self.assertFalse(trig_early)
        trig_late, _ = dm.evaluate(now=t0 + timedelta(days=31))
        self.assertTrue(trig_late)

        # 4. Hardware-Bound File Signing & Verification
        doc = os.path.join(self.tmp.name, "contract.pdf")
        with open(doc, "wb") as fh:
            fh.write(b"%PDF-1.7 signed contract content")
        sig_path, _rec = sign_file(doc, self.store.master_secret, src_usb.device_id)
        ok, _ = verify_file_signature(doc, sig_path, self.store.master_secret)
        self.assertTrue(ok)
        # Modifying file breaks signature
        with open(doc, "ab") as fh:
            fh.write(b"tampered")
        ok2, _ = verify_file_signature(doc, sig_path, self.store.master_secret)
        self.assertFalse(ok2)

        # 5. Power CLI commands
        self.assertEqual(run_cli(["status"], store=self.store), 0)
        self.assertEqual(run_cli(["audit-passwords", os.path.join(self.tmp.name, "audit_vault")], store=self.store), 0)

    def test_v26_decoy_scheduler_and_qr_transfer(self) -> None:
        from datetime import datetime, timedelta, timezone
        from usbkey_core.decoy_vault import DecoyVaultManager
        from usbkey_core.drive_storage import calculate_drive_allocation, initialize_drive_layout
        from usbkey_core.qr_transfer import build_otpauth_uri, export_offline_qr_html
        from usbkey_core.scheduler import BackupAndRotationScheduler

        # 1. Decoy / Plausible-Deniability Vault
        self.store.set_pin_record(hash_pin("111222"))
        real_dir = os.path.join(self.tmp.name, "real_vault_dir")
        decoy_mgr = DecoyVaultManager(self.store, real_dir)
        decoy_mgr.configure_decoy_pin("333444")

        kind_decoy, v_decoy = decoy_mgr.resolve_vault_for_pin("333444", real_dir)
        self.assertEqual(kind_decoy, "decoy")
        self.assertGreaterEqual(len(v_decoy.list_entries()), 3)

        kind_real, _v_real = decoy_mgr.resolve_vault_for_pin("111222", real_dir)
        self.assertEqual(kind_real, "real")

        with self.assertRaises(PermissionError):
            decoy_mgr.resolve_vault_for_pin("999999", real_dir)

        # 2. Scheduled Auto-Backup & Key Rotation Reminder
        usb_dir = os.path.join(self.tmp.name, "sched_usb")
        os.makedirs(usb_dir, exist_ok=True)
        paths = initialize_drive_layout(calculate_drive_allocation(usb_dir, 16))
        with open(os.path.join(paths["keys"], "k.bin"), "wb") as fh:
            fh.write(b"keydata")

        sched = BackupAndRotationScheduler(self.store)
        t0 = datetime.now(timezone.utc)
        sched.configure(backup_interval_hours=24, key_rotation_days=90)
        self.assertTrue(sched.is_backup_due(now=t0))
        ran, _msg = sched.run_due_backup(usb_dir, now=t0)
        self.assertTrue(ran)
        self.assertFalse(sched.is_backup_due(now=t0 + timedelta(hours=2)))
        self.assertTrue(sched.is_backup_due(now=t0 + timedelta(hours=25)))

        due_now, _ = sched.is_key_rotation_due(now=t0 + timedelta(days=10))
        self.assertFalse(due_now)
        due_later, days = sched.is_key_rotation_due(now=t0 + timedelta(days=95))
        self.assertTrue(due_later)
        self.assertGreaterEqual(days, 90)

        # 3. Offline Encrypted QR Code Transfer
        uri = build_otpauth_uri("Facebook", "user@example.com", "GEZDGNBVGY3TQOJQ")
        self.assertTrue(uri.startswith("otpauth://totp/"))
        qr_html = export_offline_qr_html(
            "Facebook 2FA QR",
            uri,
            os.path.join(self.tmp.name, "fb_qr.html"),
            encrypt_with_master=self.store.master_secret,
        )
        self.assertTrue(os.path.isfile(qr_html))
        with open(qr_html, "r", encoding="utf-8") as fh:
            content = fh.read()
            self.assertIn("<svg", content)
            self.assertIn("Encrypted", content)


if __name__ == "__main__":
    unittest.main()
