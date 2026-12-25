"""Tamper-Evident Hash-Chained Audit Log & CSV/HTML Report Exporter."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from typing import Any, Dict, List, Tuple

GENESIS_HASH = "0" * 64


def _compute_entry_hash(prev_hash: str, timestamp: str, event: str, details: Dict[str, Any]) -> str:
    canonical = json.dumps(
        {"prev_hash": prev_hash, "timestamp": timestamp, "event": event, "details": details},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class HashChainedAuditLog:
    """Append-only SHA-256 hash-chained security log that detects any deletion or tampering."""

    def __init__(self, log_path: str) -> None:
        self.log_path = log_path
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)

    def load_entries(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.log_path):
            return []
        with open(self.log_path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def append(self, event: str, **details: Any) -> Dict[str, Any]:
        entries = self.load_entries()
        prev_hash = entries[-1]["entry_hash"] if entries else GENESIS_HASH
        ts = datetime.now(timezone.utc).isoformat()
        entry_hash = _compute_entry_hash(prev_hash, ts, event, details)
        record = {
            "index": len(entries),
            "timestamp": ts,
            "event": event,
            "details": details,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }
        entries.append(record)
        with open(self.log_path, "w", encoding="utf-8") as fh:
            json.dump(entries, fh, indent=2)
        return record

    def verify_chain(self) -> Tuple[bool, str]:
        """Verify every link in the hash chain; returns (is_intact, message)."""
        entries = self.load_entries()
        expected_prev = GENESIS_HASH
        for idx, rec in enumerate(entries):
            if rec.get("prev_hash") != expected_prev:
                return False, f"Chain broken at entry #{idx}: prev_hash mismatch (possible deletion or reordering)."
            recomputed = _compute_entry_hash(
                rec["prev_hash"],
                rec["timestamp"],
                rec["event"],
                rec.get("details", {}),
            )
            if rec.get("entry_hash") != recomputed:
                return False, f"Entry #{idx} tampered: entry_hash mismatch."
            expected_prev = recomputed
        return True, f"Audit chain intact ({len(entries)} entries verified)."

    def export_csv(self, output_csv_path: str) -> str:
        entries = self.load_entries()
        with open(output_csv_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["index", "timestamp", "event", "details", "prev_hash", "entry_hash"])
            for r in entries:
                writer.writerow([
                    r["index"],
                    r["timestamp"],
                    r["event"],
                    json.dumps(r.get("details", {}), sort_keys=True),
                    r["prev_hash"],
                    r["entry_hash"],
                ])
        return output_csv_path

    def export_html(self, output_html_path: str) -> str:
        entries = self.load_entries()
        ok, status_msg = self.verify_chain()
        rows = "".join(
            f"<tr><td>{r['index']}</td><td>{html.escape(r['timestamp'])}</td>"
            f"<td><strong>{html.escape(r['event'])}</strong></td>"
            f"<td><code>{html.escape(json.dumps(r.get('details', {})))}</code></td>"
            f"<td><code>{html.escape(r['entry_hash'][:16])}...</code></td></tr>"
            for r in entries
        )
        doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>USB-Key Audit Report</title>
<style>body{{font-family:system-ui,sans-serif;margin:32px;}}table{{width:100%;border-collapse:collapse;}}th,td{{border:1px solid #ccc;padding:6px;font-size:12px;text-align:left;}}</style>
</head><body>
<h1>USB-Key Tamper-Evident Audit Log</h1>
<p><strong>Integrity Status:</strong> {'VERIFIED' if ok else 'TAMPERED'} — {html.escape(status_msg)}</p>
<table><thead><tr><th>#</th><th>Timestamp</th><th>Event</th><th>Details</th><th>Hash</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>"""
        with open(output_html_path, "w", encoding="utf-8") as fh:
            fh.write(doc)
        return output_html_path
