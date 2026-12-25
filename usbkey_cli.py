"""Power CLI & Instant Panic Lockdown Commands for USB-Key v2.5.

Commands:
    python usbkey_cli.py status
    python usbkey_cli.py lock
    python usbkey_cli.py totp <provider_or_label>
    python usbkey_cli.py health <drive_path>
    python usbkey_cli.py hosts <usb_root>
    python usbkey_cli.py audit-passwords <store_data_dir>
    python usbkey_cli.py sign <file> --device-id <id>
    python usbkey_cli.py verify <file> <sig_file>
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from usbkey_core import __version__
from usbkey_core.auth_providers import ExternalKeyVault, generate_totp_code
from usbkey_core.automount import AutoMountManager
from usbkey_core.drive_health import inspect_drive_health
from usbkey_core.fido_ssh import SSHKeyAgentBridge
from usbkey_core.file_signer import sign_file, verify_file_signature
from usbkey_core.host_devices import HostDeviceRegistry, get_current_host_identity
from usbkey_core.password_audit import audit_password_vault
from usbkey_core.platform_usb import lock_workstation
from usbkey_core.storage import ConfigStore
from usbkey_core.vault_locker import PasswordVault


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="usbkey", description=f"USB-Key v{__version__} Power CLI")
    p.add_argument("--version", action="version", version=f"USB-Key {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Show USB-Key status, quorum, enrolled keys, and current host ID")
    sub.add_parser("lock", help="Instant panic lockdown: force-dismount VeraCrypt, clear ssh-agent, and lock OS")

    p_totp = sub.add_parser("totp", help="Generate current 6-digit TOTP code for a provider/account")
    p_totp.add_argument("query", help="Provider or account label (e.g. facebook, github)")

    p_health = sub.add_parser("health", help="Run USB drive health & write/read integrity check")
    p_health.add_argument("drive_path", help="Mounted USB drive path")

    p_hosts = sub.add_parser("hosts", help="List up to 10 authorized host PCs stored on the USB drive")
    p_hosts.add_argument("usb_root", help="Mounted USB drive root path")

    p_audit = sub.add_parser("audit-passwords", help="Run offline password strength & reuse audit")
    p_audit.add_argument("store_data_dir", help="Path to USB store_data folder")

    p_sign = sub.add_parser("sign", help="Digitally sign a file with your USB-Key hardware identity")
    p_sign.add_argument("file_path")
    p_sign.add_argument("--device-id", default="PRIMARY-USB")

    p_verify = sub.add_parser("verify", help="Verify a file against its .usbkey_sig.json signature")
    p_verify.add_argument("file_path")
    p_verify.add_argument("sig_path")

    return p


def run_cli(argv: Optional[List[str]] = None, store: Optional[ConfigStore] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    st = store or ConfigStore()

    if args.command == "status":
        host = get_current_host_identity()
        print(json.dumps({
            "version": __version__,
            "host_id": host.host_id,
            "host_model": host.model,
            "enrolled_usb_keys": st.device_count(),
            "revoked_usb_keys": len(st.revoked_devices()),
            "quorum_required": st.quorum_required,
            "portable_mode": st.portable_mode,
        }, indent=2))
        return 0

    if args.command == "lock":
        AutoMountManager(st).force_dismount_all(reason="cli_panic_lock")
        SSHKeyAgentBridge.clear_ssh_agent()
        locked = lock_workstation()
        print(f"Panic lockdown executed (OS lock={locked}).")
        return 0

    if args.command == "totp":
        vault = ExternalKeyVault(st)
        q = args.query.lower()
        for rec in vault.list_keys():
            if q in rec["provider"].lower() or q in rec["account_label"].lower():
                secret = vault.reveal_key(rec["key_id"])
                if secret:
                    print(f"{rec['provider']} ({rec['account_label']}): {generate_totp_code(secret)}")
                    return 0
        print(f"No matching external key found for '{args.query}'.", file=sys.stderr)
        return 1

    if args.command == "health":
        report = inspect_drive_health(args.drive_path)
        print(json.dumps(report.to_dict(), indent=2))
        return 0 if report.status != "CRITICAL" else 2

    if args.command == "hosts":
        reg = HostDeviceRegistry(args.usb_root)
        print(json.dumps(reg.data, indent=2))
        return 0

    if args.command == "audit-passwords":
        pv = PasswordVault(args.store_data_dir, st.master_secret)
        rep = audit_password_vault(pv)
        print(json.dumps(rep.to_dict(), indent=2))
        return 0

    if args.command == "sign":
        out, rec = sign_file(args.file_path, st.master_secret, args.device_id)
        print(f"Signed -> {out} (sha256={rec['sha256'][:16]}...)")
        return 0

    if args.command == "verify":
        ok, msg = verify_file_signature(args.file_path, args.sig_path, st.master_secret)
        print(msg)
        return 0 if ok else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(run_cli())
