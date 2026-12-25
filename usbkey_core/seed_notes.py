"""Encrypted Notes & Crypto Wallet Seed Phrase Vault inside USB `store_data/`."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import secrets
from typing import Any, Dict, List, Optional

from .crypto import decrypt_secret_blob, encrypt_secret_blob

VALID_SEED_WORD_COUNTS = (12, 15, 18, 21, 24)


def mask_seed_phrase(phrase: str) -> str:
    """Return a screenshot-safe masked preview (shows only first and last word)."""
    words = phrase.strip().split()
    if len(words) <= 2:
        return "••••"
    return f"{words[0]} " + ("•••• " * (len(words) - 2)) + words[-1]


class SeedAndNotesVault:
    """Stores encrypted 12/24-word crypto wallet seed phrases and private notes strictly inside USB `store_data/`."""

    def __init__(self, store_data_dir: str, master_secret_hex: str) -> None:
        self.store_data_dir = store_data_dir
        self.master_secret_hex = master_secret_hex
        os.makedirs(self.store_data_dir, exist_ok=True)
        self.vault_path = os.path.join(self.store_data_dir, "seeds_notes.vault.json")

    def _load(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.exists(self.vault_path):
            return {}
        with open(self.vault_path, "r", encoding="utf-8") as fh:
            return json.load(fh).get("items", {})

    def _save(self, items: Dict[str, Dict[str, Any]]) -> None:
        with open(self.vault_path, "w", encoding="utf-8") as fh:
            json.dump({"version": 2, "items": items}, fh, indent=2)

    def add_seed_phrase(self, wallet_name: str, seed_phrase: str, chain: str = "multi") -> Dict[str, Any]:
        words = seed_phrase.strip().split()
        if len(words) not in VALID_SEED_WORD_COUNTS:
            raise ValueError(f"Seed phrase must contain 12, 15, 18, 21, or 24 words (got {len(words)}).")
        items = self._load()
        item_id = f"seed:{secrets.token_hex(6)}"
        encrypted = encrypt_secret_blob(self.master_secret_hex, " ".join(words))
        rec = {
            "item_id": item_id,
            "kind": "seed_phrase",
            "title": wallet_name.strip(),
            "chain": chain.strip(),
            "word_count": len(words),
            "masked_preview": mask_seed_phrase(" ".join(words)),
            "encrypted_blob": encrypted,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        items[item_id] = rec
        self._save(items)
        return rec

    def add_private_note(self, title: str, body: str) -> Dict[str, Any]:
        if not title.strip() or not body.strip():
            raise ValueError("Title and note body are required.")
        items = self._load()
        item_id = f"note:{secrets.token_hex(6)}"
        rec = {
            "item_id": item_id,
            "kind": "note",
            "title": title.strip(),
            "masked_preview": f"{len(body)} chars (encrypted)",
            "encrypted_blob": encrypt_secret_blob(self.master_secret_hex, body),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        items[item_id] = rec
        self._save(items)
        return rec

    def reveal_item(self, item_id: str) -> Optional[str]:
        rec = self._load().get(item_id)
        if not rec:
            return None
        return decrypt_secret_blob(self.master_secret_hex, rec["encrypted_blob"])

    def list_items(self) -> List[Dict[str, Any]]:
        return list(self._load().values())
