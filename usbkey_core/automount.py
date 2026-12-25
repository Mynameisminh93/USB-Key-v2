"""Auto-mount and force-dismount manager for VeraCrypt USB containers."""

from __future__ import annotations

import logging
import os
import platform
from typing import Dict, List, Optional, Tuple

from .drive_storage import VeraCryptManager
from .storage import ConfigStore
from .windows_hello import WindowsHelloBridge

logger = logging.getLogger("usbkey.automount")


class AutoMountManager:
    """Automatically mounts VeraCrypt containers on unlock and force-dismounts on unplug/attack."""

    def __init__(
        self,
        store: ConfigStore,
        vc_manager: Optional[VeraCryptManager] = None,
    ) -> None:
        self.store = store
        self.vc = vc_manager or VeraCryptManager()
        self.mounted_targets: Dict[str, List[str]] = {}  # device_id -> list of mount targets

    @staticmethod
    def _default_mount_target(volume_name: str, index: int) -> str:
        if platform.system().lower() == "windows":
            # Assign high drive letters (X:, Y:, Z:, W:)
            letters = ["X", "Y", "Z", "W", "V"]
            return f"{letters[index % len(letters)]}:"
        base = os.path.expanduser("~/.usbkey_mounts")
        target = os.path.join(base, volume_name)
        os.makedirs(target, exist_ok=True)
        return target

    def mount_device_volumes(
        self,
        device_id: str,
        require_hello: bool = True,
    ) -> Tuple[bool, List[str], str]:
        """Unseal 256-char VeraCrypt password (via Windows Hello) and mount all volumes for device_id."""
        cfg = self.store.data.get("drive_storage", {}).get(device_id)
        if not cfg:
            return False, [], "No VeraCrypt drive storage configured for this device."

        if not self.vc.is_available():
            return False, [], "VeraCrypt binary is not installed."

        sealed = cfg.get("sealed_veracrypt_password", "")
        pw_256 = WindowsHelloBridge.unseal_veracrypt_password(
            self.store.master_secret,
            sealed,
            require_hello=require_hello,
        )
        if not pw_256:
            return False, [], "Failed to unseal 256-character VeraCrypt password (Windows Hello denied or invalid)."

        volume_paths: Dict[str, str] = cfg.get("volume_paths", {})
        mounted: List[str] = []
        for idx, (name, vpath) in enumerate(volume_paths.items()):
            if not os.path.exists(vpath):
                continue
            target = self._default_mount_target(name, idx)
            res = self.vc.mount_volume(vpath, target, pw_256)
            if res.returncode == 0:
                mounted.append(target)
                logger.info("Mounted VeraCrypt volume '%s' at %s", name, target)
            else:
                logger.warning("Failed to mount '%s': %s", name, res.stderr or res.stdout)

        self.mounted_targets[device_id] = mounted
        self.store.log_event("VERACRYPT_MOUNTED", device_id=device_id, targets=mounted)
        self.store.save()
        return bool(mounted), mounted, f"Mounted {len(mounted)} volume(s)."

    def dismount_device_volumes(self, device_id: str) -> List[str]:
        """Dismount all VeraCrypt volumes associated with a specific device."""
        targets = self.mounted_targets.pop(device_id, [])
        dismounted: List[str] = []
        if not targets or not self.vc.is_available():
            return dismounted
        for target in targets:
            res = self.vc.dismount_volume(target)
            if res.returncode == 0:
                dismounted.append(target)
        self.store.log_event("VERACRYPT_DISMOUNTED", device_id=device_id, targets=dismounted)
        self.store.save()
        return dismounted

    def force_dismount_all(self, reason: str = "lock_or_attack") -> List[str]:
        """Force-dismount every tracked VeraCrypt volume immediately (on unplug, duress, or attack)."""
        all_dismounted: List[str] = []
        for dev_id in list(self.mounted_targets.keys()):
            all_dismounted.extend(self.dismount_device_volumes(dev_id))
        if all_dismounted:
            self.store.log_event("VERACRYPT_FORCE_DISMOUNT_ALL", reason=reason, targets=all_dismounted)
            self.store.save()
        return all_dismounted
