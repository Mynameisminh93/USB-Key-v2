"""Offline Password Strength, Reuse & Entropy Auditor for USB PasswordVault."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
import hashlib
import math
import string
from typing import Dict, List

from .vault_locker import PasswordVault

COMMON_WEAK = {"password", "123456", "12345678", "qwerty", "admin", "letmein", "welcome", "iloveyou", "abc123"}


def estimate_entropy_bits(password: str) -> float:
    """Estimate Shannon-like character-pool entropy in bits."""
    if not password:
        return 0.0
    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c in string.digits for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += 32
    if any(c.isspace() for c in password):
        pool += 1
    pool = max(pool, 1)
    return round(len(password) * math.log2(pool), 1)


@dataclass
class PasswordAuditReport:
    total_entries: int
    score: int  # 0 to 100
    weak_sites: List[str]
    reused_sites: List[str]
    findings: List[str]

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def audit_password_vault(vault: PasswordVault) -> PasswordAuditReport:
    """Audit all entries in `vault` offline without exposing plaintext passwords in findings."""
    entries = vault.list_entries()
    if not entries:
        return PasswordAuditReport(0, 100, [], [], ["Vault is empty."])

    weak_sites: List[str] = []
    findings: List[str] = []
    hash_to_sites: Dict[str, List[str]] = defaultdict(list)

    for rec in entries:
        full = vault.get_entry(rec["entry_id"])
        if not full:
            continue
        site = full["site"]
        pw = full["password"]
        ent = estimate_entropy_bits(pw)
        if pw.lower() in COMMON_WEAK or len(pw) < 10 or ent < 50.0:
            weak_sites.append(site)
            findings.append(f"Weak password on '{site}' (len={len(pw)}, entropy={ent} bits).")
        pw_digest = hashlib.sha256(pw.encode("utf-8")).hexdigest()
        hash_to_sites[pw_digest].append(site)

    reused_sites: List[str] = []
    for sites in hash_to_sites.values():
        if len(sites) > 1:
            reused_sites.extend(sites)
            findings.append(f"Reused password detected across: {', '.join(sites)}.")

    penalty = (len(weak_sites) * 18) + (len(reused_sites) * 12)
    score = max(0, min(100, 100 - penalty))
    return PasswordAuditReport(
        total_entries=len(entries),
        score=score,
        weak_sites=sorted(set(weak_sites)),
        reused_sites=sorted(set(reused_sites)),
        findings=findings,
    )
