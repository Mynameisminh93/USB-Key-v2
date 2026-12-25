"""Dead Man's Switch / Inactivity Auto-Revoke for USB-Key v2.5."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from .storage import ConfigStore


class DeadManSwitch:
    """Automatically flags expiration & revokes access if the user fails to check in within X days."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def configure(self, max_days_without_checkin: int) -> None:
        days = max(0, int(max_days_without_checkin))
        self.store.data["deadman_max_days"] = days
        self.checkin()

    def checkin(self, now: Optional[datetime] = None) -> str:
        ts = (now or datetime.now(timezone.utc)).isoformat()
        self.store.data["deadman_last_checkin"] = ts
        self.store.log_event("DEADMAN_CHECKIN")
        self.store.save()
        return ts

    def evaluate(self, now: Optional[datetime] = None) -> Tuple[bool, str]:
        """Return (triggered, message). Triggered is True when inactivity exceeds `deadman_max_days`."""
        max_days = int(self.store.data.get("deadman_max_days", 0))
        if max_days <= 0:
            return False, "Dead Man's Switch is disabled."
        last_str = self.store.data.get("deadman_last_checkin")
        if not last_str:
            return False, "No check-in recorded yet."

        current = now or datetime.now(timezone.utc)
        last_dt = datetime.fromisoformat(last_str)
        deadline = last_dt + timedelta(days=max_days)
        if current >= deadline:
            self.store.log_event("DEADMAN_TRIGGERED", max_days=max_days, last_checkin=last_str)
            self.store.save()
            return True, f"Dead Man's Switch triggered ({max_days} days elapsed without check-in)."

        rem_days = (deadline - current).days
        return False, f"Active — {rem_days} day(s) remaining before Dead Man's Switch triggers."
