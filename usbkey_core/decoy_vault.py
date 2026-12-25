"""Decoy / Plausible-Deniability Vault for USB-Key v2.6.

Entering the Decoy PIN opens a believable secondary vault with realistic dummy entries
instead of the real vault, providing plausible deniability under coercion.
"""

from __future__ import annotations

import os
from typing import Dict, List, Tuple

from .crypto import generate_random_secret, hash_pin, verify_pin
from .storage import ConfigStore
from .vault_locker import PasswordVault


DEFAULT_DECOY_ENTRIES: List[Tuple[str, str, str, str]] = [
    ("reddit.com", "daily_reader92", "SunnyDay!2024", "Forum account"),
    ("spotify.com", "music.fan@example.com", "Playlist#8841", "Family plan"),
    ("amazon.com", "shopper.home@example.com", "OrderTrack$55", "Shopping"),
]


class DecoyVaultManager:
    """Manages an optional Decoy PIN and isolated believable fake vault."""

    def __init__(self, store: ConfigStore, store_data_dir: str) -> None:
        self.store = store
        self.decoy_dir = os.path.join(store_data_dir, ".decoy_vault")

    def configure_decoy_pin(self, decoy_pin: str, seed_defaults: bool = True) -> PasswordVault:
        """Set the Decoy PIN (salted scrypt) and initialize a believable decoy PasswordVault."""
        decoy_secret = self.store.data.get("decoy_secret") or generate_random_secret(32)
        self.store.data["decoy_pin"] = hash_pin(decoy_pin)
        self.store.data["decoy_secret"] = decoy_secret
        self.store.log_event("DECOY_VAULT_CONFIGURED")
        self.store.save()

        vault = PasswordVault(self.decoy_dir, decoy_secret)
        if seed_defaults and not vault.list_entries():
            for site, user, pw, notes in DEFAULT_DECOY_ENTRIES:
                vault.add_entry(site, user, pw, notes=notes)
        return vault

    def is_decoy_pin(self, pin: str) -> bool:
        rec = self.store.data.get("decoy_pin")
        if not rec:
            return False
        return verify_pin(pin, rec)

    def open_decoy_vault(self) -> PasswordVault:
        decoy_secret = self.store.data.get("decoy_secret")
        if not decoy_secret:
            raise RuntimeError("Decoy vault is not configured.")
        return PasswordVault(self.decoy_dir, decoy_secret)

    def resolve_vault_for_pin(self, pin: str, real_store_data_dir: str) -> Tuple[str, PasswordVault]:
        """Return ('real', real_vault) or ('decoy', decoy_vault) depending on which PIN was entered."""
        if self.is_decoy_pin(pin):
            return "decoy", self.open_decoy_vault()
        real_pin_rec = self.store.data.get("pin")
        if real_pin_rec and verify_pin(pin, real_pin_rec):
            return "real", PasswordVault(real_store_data_dir, self.store.master_secret)
        raise PermissionError("Invalid PIN.")
