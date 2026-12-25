"""USB-Key v2.1 background security monitor (cross-platform: Windows, Linux, macOS).

Features:
- Drive-letter-independent hardware verification (up to 10 authorized USB devices)
- Real OS workstation locking (LockWorkStation / loginctl / CGSession)
- Auto-mount VeraCrypt 256-char volumes on unlock; force-dismount + clear ssh-agent on unplug/attack/duress
- Attack detection -> automatic device removal, permanent blocklisting, real-time intrusion alerts, and zero response
- Duress PIN & Inactivity Auto-Lock Watchdog
- Hot-plug enrollment via 15-second continuous Enter hold (ONLY when unlocked)
- Thread-safe GUI + optional system tray (pystray) with zero busy-wait CPU spin
"""

from __future__ import annotations

import logging
import os
import queue
import sys
import threading
from typing import Optional, Set

from usbkey_core import ENROLL_HOLD_SECONDS, __version__
from usbkey_core.alerts import AlertDispatcher
from usbkey_core.auth_providers import BiometricProvider
from usbkey_core.automount import AutoMountManager
from usbkey_core.fido_ssh import SSHKeyAgentBridge
from usbkey_core.hardening import DuressPinManager, InactivityWatchdog
from usbkey_core.panic_wipe import PanicWipeManager
from usbkey_core.platform_usb import USBDevice, list_usb_devices, lock_workstation
from usbkey_core.security import SecurityEngine, VerificationStatus
from usbkey_core.storage import ConfigStore

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("usbkey")


class USBKeyMonitor:
    """Monitors USB insertions/removals and enforces lock, VeraCrypt auto-mount, alerts, and enrollment."""

    def __init__(
        self,
        store: Optional[ConfigStore] = None,
        poll_interval: float = 1.5,
        headless: bool = False,
        idle_timeout_seconds: float = 0.0,
    ) -> None:
        self.store = store or ConfigStore()
        self.engine = SecurityEngine(self.store)
        self.automount = AutoMountManager(self.store)
        self.alerts = AlertDispatcher(self.store)
        self.duress = DuressPinManager(self.store)
        self.panic_wipe = PanicWipeManager(self.store)
        self.watchdog = InactivityWatchdog(
            timeout_seconds=idle_timeout_seconds or float(self.store.data.get("idle_timeout_seconds", 0.0))
        )

        self.poll_interval = poll_interval
        self.headless = headless
        self.is_unlocked: bool = False
        self.paused: bool = False
        self._stop_event = threading.Event()
        self._seen_unregistered: Set[str] = set()
        self._ui_queue: "queue.Queue[tuple[str, USBDevice]]" = queue.Queue()

    def pause(self) -> None:
        self.paused = True
        logger.info("USB-Key monitoring paused.")

    def resume(self) -> None:
        self.paused = False
        logger.info("USB-Key monitoring resumed.")

    def stop(self) -> None:
        self._stop_event.set()

    def _lockdown(self, reason: str, device_id: str = "", alert: bool = False) -> None:
        """Force-dismount VeraCrypt volumes, clear ssh-agent, lock OS, and optionally dispatch intrusion alert."""
        self.is_unlocked = False
        self.automount.force_dismount_all(reason=reason)
        SSHKeyAgentBridge.clear_ssh_agent()
        if alert:
            self.alerts.dispatch_intrusion_alert(
                title="USB-Key Security Alert",
                detail=reason,
                device_id=device_id,
            )
        lock_workstation()

    def _authenticate_for_unlock(self, device: USBDevice) -> bool:
        if self.headless:
            if self.store.data.get("biometrics_enabled"):
                res = BiometricProvider.verify("Unlock USB-Key")
                return res.success
            return False

        from usbkey_core.ui import prompt_unlock_dialog

        def on_pin(pin: str):
            if self.panic_wipe.is_wipe_pin(pin):
                self.panic_wipe.execute_panic_wipe(device.mount_point, reason="wipe_pin_entered")
                self._lockdown("Wipe PIN entered — sensitive USB files shredded.", device_id=device.device_id, alert=True)
                return False, "Session locked.", True
            if self.duress.is_duress_pin(pin):
                self.store.log_event("DURESS_PIN_ENTERED", device_id=device.device_id)
                self.store.save()
                self._lockdown("Duress PIN entered — silent lockdown triggered.", device_id=device.device_id, alert=True)
                return False, "Session locked.", True
            return self.engine.check_pin_attempt(device, pin)

        def on_bio():
            res = BiometricProvider.verify("Unlock USB-Key")
            return res.success, res.message

        unlocked, attack = prompt_unlock_dialog(
            device=device,
            biometrics_enabled=bool(self.store.data.get("biometrics_enabled")),
            on_pin_submit=on_pin,
            on_biometric_submit=on_bio,
        )
        if attack:
            logger.warning("Attack/duress triggered during unlock on %s; locking workstation.", device.device_id)
            self._lockdown(f"Attack/duress during unlock on {device.device_id}", device_id=device.device_id, alert=True)
            return False
        return unlocked

    def _handle_hotplug_enrollment(self, device: USBDevice) -> None:
        """Allow enrolling a newly plugged-in USB device ONLY while unlocked, with 15s Enter hold."""
        allowed, reason = self.engine.can_enroll(device, is_unlocked=self.is_unlocked)
        if not allowed:
            logger.debug("Skipping enrollment for %s: %s", device.device_id, reason)
            return
        if self.headless:
            logger.info("New USB device %s detected while unlocked; run config.py to enroll.", device.device_id)
            return

        from usbkey_core.ui import prompt_hold_enter_to_enroll

        timer = prompt_hold_enter_to_enroll(device, hold_seconds=ENROLL_HOLD_SECONDS)
        if timer is not None and timer.is_complete():
            try:
                methods = ["pin"] + (["biometrics"] if self.store.data.get("biometrics_enabled") else [])
                rec = self.engine.enroll_device(
                    device,
                    is_unlocked=self.is_unlocked,
                    hold_timer=timer,
                    require_hold=True,
                    auth_methods=methods,
                )
                logger.info("Hot-plug enrolled USB key: %s (%s)", rec["model"], rec["device_id"])
            except PermissionError as exc:
                logger.warning("Hot-plug enrollment rejected: %s", exc)

    def poll_once(self) -> None:
        """Run a single scan cycle across all connected USB devices."""
        if self.paused:
            return

        # 0. Inactivity auto-lock check
        if self.is_unlocked and self.watchdog.should_lock():
            logger.info("Inactivity timeout reached. Dismounting VeraCrypt and locking workstation.")
            self._lockdown("Inactivity timeout auto-lock", alert=False)
            return

        connected = list_usb_devices()
        connected_ids = {d.device_id for d in connected}
        self._seen_unregistered.intersection_update(connected_ids)

        quorum_met, valid_results, all_results = self.engine.check_quorum(connected)
        valid_res = valid_results[0] if quorum_met and valid_results else None

        # 1. Handle any attack detections immediately (device is already auto-revoked & ignored)
        for res in all_results:
            if res.status == VerificationStatus.ATTACK_DETECTED:
                logger.error("SECURITY ATTACK DETECTED on %s: %s", res.device.device_id, res.reason)
                self._lockdown(res.reason, device_id=res.device.device_id, alert=True)

        # 2. Enforce M-of-N quorum presence of authorized USB keys
        if not quorum_met or valid_res is None:
            if self.is_unlocked:
                logger.info(
                    "USB key quorum not met (%d/%d). Force-dismounting VeraCrypt and locking workstation.",
                    len(valid_results),
                    self.store.quorum_required,
                )
                self._lockdown("Authorized USB key quorum lost", alert=False)
            return

        # 3. Valid USB key is present — authenticate if currently locked
        if not self.is_unlocked:
            if self._authenticate_for_unlock(valid_res.device):
                self.is_unlocked = True
                logger.info("System unlocked with USB key %s (%s).", valid_res.device.model, valid_res.device.device_id)
                # Auto-mount VeraCrypt volumes if configured for this device or mount point
                for lookup_id in (valid_res.device.device_id, valid_res.device.mount_point):
                    if lookup_id in self.store.data.get("drive_storage", {}):
                        self.automount.mount_device_volumes(
                            lookup_id,
                            require_hello=bool(self.store.data.get("biometrics_enabled")),
                        )
            else:
                lock_workstation()
                return

        # 4. System is UNLOCKED: offer 15-second Enter-hold enrollment for any newly plugged unregistered USB
        if self.is_unlocked and self.store.device_count() < self.store.max_devices:
            for res in all_results:
                if (
                    res.status == VerificationStatus.UNREGISTERED
                    and res.device.device_id not in self._seen_unregistered
                ):
                    self._seen_unregistered.add(res.device.device_id)
                    self._handle_hotplug_enrollment(res.device)

    def _start_systray_background(self) -> None:
        if self.headless:
            return
        try:
            import pystray  # type: ignore
            from PIL import Image  # type: ignore
        except ImportError:
            logger.info("pystray/Pillow not installed; running without system tray icon.")
            return

        icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.ico")
        try:
            image = Image.open(icon_path) if os.path.exists(icon_path) else Image.new("RGB", (64, 64), (46, 160, 67))
        except Exception:
            image = Image.new("RGB", (64, 64), (46, 160, 67))

        menu = pystray.Menu(
            pystray.MenuItem("Resume Lock", lambda _icon, _item: self.resume()),
            pystray.MenuItem("Pause Lock", lambda _icon, _item: self.pause()),
            pystray.MenuItem("Force Dismount & Lock", lambda _icon, _item: self._lockdown("Manual tray lock")),
            pystray.MenuItem("Quit", lambda icon, _item: (self.stop(), icon.stop())),
        )
        tray = pystray.Icon("USB-Key", image, f"USB-Key v{__version__}", menu)
        threading.Thread(target=tray.run, daemon=True).start()

    def run(self) -> None:
        logger.info(
            "USB-Key v%s monitor started (%d/%d devices registered).",
            __version__,
            self.store.device_count(),
            self.store.max_devices,
        )
        self._start_systray_background()
        try:
            while not self._stop_event.is_set():
                self.poll_once()
                self._stop_event.wait(self.poll_interval)
        except KeyboardInterrupt:
            logger.info("USB-Key monitor stopped by user.")


def main() -> None:
    headless = "--headless" in sys.argv
    if "--portable" in sys.argv:
        os.environ["USBKEY_PORTABLE"] = "1"
    monitor = USBKeyMonitor(headless=headless)
    monitor.run()


if __name__ == "__main__":
    main()
