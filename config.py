"""USB-Key v2 interactive configuration CLI.

Supports:
- Managing up to 10 hardware-bound USB security keys (device_id, model, HMAC keyfile)
- 15-second Enter-hold enrollment verification
- Salted scrypt PIN setup with confirmation
- OS Biometrics (Windows Hello Fingerprint/Face ID, macOS Touch ID, Linux fprintd)
- External account keys (Facebook, Google, GitHub OAuth2 PKCE & TOTP 2FA keys)
- Security log & revoked/blocklisted device management
- Cross-platform autostart registration
"""

from __future__ import annotations

import getpass
import os
import platform
import shutil
import sys
import time

try:
    from colorama import Fore, init as colorama_init
    colorama_init(autoreset=True)
except ImportError:
    class _Dummy:
        RED = GREEN = YELLOW = BLUE = CYAN = RESET = ""
    Fore = _Dummy()  # type: ignore

from usbkey_core import ENROLL_HOLD_SECONDS, MAX_DEVICES, __version__
from usbkey_core.auth_providers import (
    BiometricProvider,
    ExternalKeyVault,
    OAUTH_PROVIDERS,
    build_oauth_authorize_url,
    generate_totp_code,
)
from usbkey_core.crypto import hash_pin, verify_pin
from usbkey_core.drive_storage import (
    VERACRYPT_GITHUB_URL,
    VeraCryptManager,
    calculate_drive_allocation,
    generate_veracrypt_password,
    initialize_drive_layout,
)
from usbkey_core.platform_usb import list_usb_devices
from usbkey_core.security import HoldTimer, SecurityEngine
from usbkey_core.storage import ConfigStore
from usbkey_core.windows_hello import WindowsHelloBridge


def prompt_new_pin(store: ConfigStore) -> None:
    while True:
        pin = getpass.getpass("Enter a new PIN (at least 6 digits/characters, hidden): ").strip()
        if len(pin) < 6:
            print(f"{Fore.YELLOW}[WARN] PIN must be at least 6 characters.")
            continue
        confirm = getpass.getpass("Confirm PIN: ").strip()
        if pin != confirm:
            print(f"{Fore.YELLOW}[WARN] PINs do not match. Try again.")
            continue
        store.set_pin_record(hash_pin(pin))
        print(f"{Fore.GREEN}[SUCCESS] Salted scrypt PIN saved locally in {store.config_path}.")
        return


def authenticate_admin(store: ConfigStore) -> bool:
    """Require current PIN or OS Biometrics before privileged configuration changes."""
    if not store.data.get("pin"):
        return True
    if store.data.get("biometrics_enabled"):
        choice = input("Authenticate via (1) PIN or (2) Fingerprint/Face ID? [1]: ").strip() or "1"
        if choice == "2":
            res = BiometricProvider.verify("Authenticate to manage USB-Key settings")
            print(f"{Fore.GREEN if res.success else Fore.RED}[BIOMETRICS] {res.message}")
            return res.success
    pin = getpass.getpass("Enter current PIN: ").strip()
    if verify_pin(pin, store.data["pin"]):
        return True
    print(f"{Fore.RED}[ERROR] Invalid PIN.")
    return False


def enroll_usb_cli(store: ConfigStore, engine: SecurityEngine) -> None:
    if store.device_count() >= store.max_devices:
        print(f"{Fore.RED}[ERROR] Maximum limit of {store.max_devices} authorized devices reached.")
        return

    devices = list_usb_devices()
    if not devices:
        print(f"{Fore.RED}[ERROR] No mounted USB mass-storage devices detected.")
        return

    print(f"\n{Fore.BLUE}[INFO] Connected USB mass-storage devices:")
    for idx, dev in enumerate(devices, start=1):
        status = "REVOKED" if store.is_revoked(dev.device_id) else (
            "ENROLLED" if store.is_registered(dev.device_id) else "NEW"
        )
        print(f"  {idx}. [{status}] {dev.model} | ID: {dev.device_id} | Mount: {dev.mount_point}")

    raw = input("Select device number to enroll (or blank to cancel): ").strip()
    if not raw:
        return
    try:
        idx = int(raw) - 1
        if idx < 0 or idx >= len(devices):
            raise ValueError
    except ValueError:
        print(f"{Fore.RED}[ERROR] Invalid selection.")
        return

    selected = devices[idx]
    allowed, reason = engine.can_enroll(selected, is_unlocked=True)
    if not allowed:
        print(f"{Fore.RED}[ERROR] Cannot enroll: {reason}")
        return

    label = input(f"Friendly label [{selected.model}]: ").strip() or selected.model
    print(f"\n{Fore.CYAN}To enroll '{selected.model}', you must hold ENTER continuously for {ENROLL_HOLD_SECONDS:.0f} seconds.")

    timer = None
    try:
        from usbkey_core.ui import prompt_hold_enter_to_enroll
        timer = prompt_hold_enter_to_enroll(selected, hold_seconds=ENROLL_HOLD_SECONDS)
    except Exception:
        # Headless fallback: timed confirmation prompt
        print(f"{Fore.YELLOW}[INFO] GUI unavailable; using terminal 15-second confirmation countdown.")
        input("Press ENTER to start 15-second enrollment hold (Ctrl+C to abort)...")
        timer = HoldTimer(required_seconds=ENROLL_HOLD_SECONDS)
        timer.press()
        try:
            for sec in range(int(ENROLL_HOLD_SECONDS)):
                print(f"  Enrolling... {sec + 1}/{int(ENROLL_HOLD_SECONDS)}s", end="\r", flush=True)
                time.sleep(1)
            print()
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}[CANCELLED] Enrollment aborted.")
            return

    if timer is None or not timer.is_complete():
        print(f"{Fore.YELLOW}[CANCELLED] 15-second Enter hold was not completed.")
        return

    methods = ["pin"]
    if store.data.get("biometrics_enabled"):
        methods.append("biometrics")

    record = engine.enroll_device(
        selected,
        is_unlocked=True,
        hold_timer=timer,
        require_hold=True,
        label=label,
        auth_methods=methods,
    )
    print(
        f"{Fore.GREEN}[SUCCESS] Enrolled device {record['label']} ({record['device_id']}). "
        f"Active keys: {store.device_count()}/{store.max_devices}."
    )


def show_devices(store: ConfigStore) -> None:
    devices = store.active_devices()
    print(f"\n{Fore.BLUE}=== Authorized USB Devices ({len(devices)}/{store.max_devices}) ===")
    if not devices:
        print("  (none)")
    for idx, rec in enumerate(devices.values(), start=1):
        print(
            f"  {idx}. {rec['label']} | Model: {rec['model']} | ID: {rec['device_id']} | "
            f"Methods: {', '.join(rec.get('auth_methods', ['pin']))}"
        )

    revoked = store.revoked_devices()
    if revoked:
        print(f"\n{Fore.RED}=== Revoked / Blocklisted Devices ({len(revoked)}) ===")
        for rec in revoked.values():
            print(f"  - {rec['model']} | ID: {rec['device_id']} | Reason: {rec['reason']}")


def manage_biometrics(store: ConfigStore) -> None:
    available = BiometricProvider.detect_available_methods()
    print(f"\n{Fore.BLUE}Detected OS biometric methods: {', '.join(available) if available else 'None'}")
    current = store.data.get("biometrics_enabled", False)
    choice = input(f"Enable Fingerprint / Face ID unlock? (currently {'ON' if current else 'OFF'}) [y/N]: ").strip().lower()
    if choice == "y":
        res = BiometricProvider.verify("Test Fingerprint / Face ID for USB-Key")
        print(f"{Fore.GREEN if res.success else Fore.YELLOW}[BIOMETRICS] {res.message}")
        if res.success:
            store.set_biometrics_enabled(True)
            print(f"{Fore.GREEN}[SUCCESS] Biometrics enabled.")
        else:
            force = input("Verification did not succeed. Enable anyway? [y/N]: ").strip().lower()
            if force == "y":
                store.set_biometrics_enabled(True)
    else:
        store.set_biometrics_enabled(False)
        print(f"{Fore.YELLOW}[INFO] Biometrics disabled.")


def manage_external_keys(store: ConfigStore) -> None:
    vault = ExternalKeyVault(store)
    print(f"\n{Fore.BLUE}=== External Keys (Facebook, Google, GitHub, TOTP, Custom) ===")
    existing = vault.list_keys()
    for idx, k in enumerate(existing, start=1):
        print(f"  {idx}. [{k['provider']}] {k['account_label']} (id={k['key_id']}, device={k.get('device_id') or 'any'})")

    print("\nOptions:")
    print("  1. Import TOTP / 2FA secret key (e.g., Facebook, Google, GitHub authenticator key)")
    print("  2. Start OAuth2 PKCE link (Facebook / Google / GitHub)")
    print("  3. Generate TOTP code for an existing key")
    print("  0. Back")
    sub = input("Choose: ").strip()

    if sub == "1":
        provider = input("Provider (facebook / google / github / custom): ").strip().lower() or "custom"
        label = input("Account label (e.g., my-facebook): ").strip() or provider
        secret = getpass.getpass("Paste secret / recovery key / Base32 TOTP key (hidden): ").strip()
        if not secret:
            print(f"{Fore.YELLOW}[CANCELLED] Empty secret.")
            return
        rec = vault.import_key(provider, label, secret)
        print(f"{Fore.GREEN}[SUCCESS] Stored encrypted {provider} key (id={rec['key_id']}).")
    elif sub == "2":
        provider = input(f"Provider ({'/'.join(OAUTH_PROVIDERS)}): ").strip().lower()
        client_id = input("OAuth App Client ID: ").strip()
        if not client_id:
            print(f"{Fore.YELLOW}[CANCELLED] Client ID required.")
            return
        try:
            url, _state, verifier = build_oauth_authorize_url(provider, client_id)
        except ValueError as exc:
            print(f"{Fore.RED}[ERROR] {exc}")
            return
        print(f"\n{Fore.CYAN}Open this URL in your browser to authorize:\n  {url}\n")
        token = getpass.getpass("Paste the resulting authorization code or token (hidden, blank to cancel): ").strip()
        if token:
            label = input(f"Account label [{provider}]: ").strip() or provider
            rec = vault.import_key(provider, label, f"code={token}|verifier={verifier}")
            print(f"{Fore.GREEN}[SUCCESS] Saved encrypted {provider} OAuth key (id={rec['key_id']}).")
    elif sub == "3":
        key_id = input("Enter key_id: ").strip()
        secret = vault.reveal_key(key_id)
        if not secret:
            print(f"{Fore.RED}[ERROR] Key not found or integrity check failed.")
            return
        try:
            code = generate_totp_code(secret)
            print(f"{Fore.GREEN}[TOTP] Current 6-digit code: {code}")
        except Exception as exc:
            print(f"{Fore.RED}[ERROR] Could not compute TOTP (is it a valid Base32 secret?): {exc}")


def configure_autostart() -> None:
    system = platform.system().lower()
    script_path = os.path.abspath("usbkey.py")
    if system == "windows":
        try:
            from win32com.client import Dispatch  # type: ignore
            startup_folder = os.path.join(
                os.getenv("APPDATA", ""),
                "Microsoft", "Windows", "Start Menu", "Programs", "Startup",
            )
            pyw_path = os.path.abspath("usbkey.pyw")
            shutil.copy(script_path, pyw_path)
            shell = Dispatch("WScript.Shell")
            shortcut = shell.CreateShortCut(os.path.join(startup_folder, "usbkey.lnk"))
            shortcut.TargetPath = pyw_path
            shortcut.WorkingDirectory = os.path.dirname(pyw_path)
            shortcut.IconLocation = os.path.abspath("icon.ico")
            shortcut.save()
            print(f"{Fore.GREEN}[SUCCESS] Windows Startup shortcut created.")
        except Exception as exc:
            print(f"{Fore.RED}[ERROR] Failed to create Windows startup shortcut: {exc}")
    elif system == "linux":
        autostart_dir = os.path.expanduser("~/.config/autostart")
        os.makedirs(autostart_dir, exist_ok=True)
        desktop_file = os.path.join(autostart_dir, "usb-key.desktop")
        content = (
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=USB-Key Security\n"
            f"Exec={sys.executable} {script_path}\n"
            "Hidden=false\n"
            "NoDisplay=false\n"
            "X-GNOME-Autostart-enabled=true\n"
        )
        with open(desktop_file, "w", encoding="utf-8") as fh:
            fh.write(content)
        print(f"{Fore.GREEN}[SUCCESS] Linux autostart entry created at {desktop_file}.")
    elif system == "darwin":
        agents_dir = os.path.expanduser("~/Library/LaunchAgents")
        os.makedirs(agents_dir, exist_ok=True)
        plist_path = os.path.join(agents_dir, "com.usbkey.daemon.plist")
        plist_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.usbkey.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>{sys.executable}</string>
    <string>{script_path}</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"""
        with open(plist_path, "w", encoding="utf-8") as fh:
            fh.write(plist_xml)
        print(f"{Fore.GREEN}[SUCCESS] macOS LaunchAgent created at {plist_path}.")


def configure_drive_storage_and_veracrypt(store: ConfigStore) -> None:
    print(f"\n{Fore.CYAN}=== Drive-Only Storage, VeraCrypt (256-char) & Windows Hello ===")
    drive_path = input("Type the exact USB drive path to use (e.g. E:\\ or /media/user/USB): ").strip()
    if not drive_path or not os.path.isdir(drive_path):
        print(f"{Fore.RED}[ERROR] Drive path '{drive_path}' does not exist or is not mounted.")
        return

    raw_gb = input("Type the USB drive capacity in whole GB (e.g. 15, 16, 32, 64): ").strip()
    try:
        total_gb = int(raw_gb)
        allocation = calculate_drive_allocation(drive_path, total_gb)
    except ValueError as exc:
        print(f"{Fore.RED}[ERROR] {exc}")
        return

    print(f"\n{Fore.BLUE}Calculated Drive-Only Layout ({allocation.parity.upper()} — {allocation.total_gb} GB):")
    if allocation.parity == "odd":
        print(f"  - Install Data : {allocation.install_data_gb:.2f} GB (3 GB from half)")
        print(f"  - Store Data   : {allocation.store_data_gb:.2f} GB (remaining)")
    else:
        print(f"  - Store Data   : {allocation.store_data_gb:.2f} GB")
        print(f"  - Keys         : {allocation.keys_gb:.2f} GB (half of remaining)")
        print(f"  - Backup Keys  : {allocation.backup_keys_gb:.2f} GB (half of remaining)")

    paths = initialize_drive_layout(allocation)
    print(f"{Fore.GREEN}[SUCCESS] Initialized drive-only storage layout at {paths['root']}.")

    # Generate 256-character VeraCrypt password and seal via Windows Hello / DPAPI
    pw_256 = generate_veracrypt_password()
    sealed_pw = WindowsHelloBridge.seal_veracrypt_password(store.master_secret, pw_256)

    vc = VeraCryptManager()
    volume_paths: dict[str, str] = {}
    if allocation.parity == "odd":
        volume_paths["install_data"] = os.path.join(paths["install_data"], "install_data.hc")
        volume_paths["store_data"] = os.path.join(paths["store_data"], "store_data.hc")
    else:
        volume_paths["store_data"] = os.path.join(paths["store_data"], "store_data.hc")
        volume_paths["keys"] = os.path.join(paths["keys"], "keys.hc")
        volume_paths["backup_keys"] = os.path.join(paths["backup_keys"], "backup_keys.hc")

    if vc.is_available():
        run_vc = input("VeraCrypt detected! Create encrypted VeraCrypt containers now? [y/N]: ").strip().lower()
        if run_vc == "y":
            sizes = (
                {"install_data": allocation.install_data_gb, "store_data": allocation.store_data_gb}
                if allocation.parity == "odd"
                else {"store_data": allocation.store_data_gb, "keys": allocation.keys_gb, "backup_keys": allocation.backup_keys_gb}
            )
            for name, vpath in volume_paths.items():
                print(f"{Fore.CYAN}Creating VeraCrypt volume '{name}' ({sizes[name]:.2f} GB) with 256-char password...")
                res = vc.create_volume(vpath, sizes[name], pw_256)
                if res.returncode == 0:
                    print(f"{Fore.GREEN}[SUCCESS] Created {vpath}")
                else:
                    print(f"{Fore.RED}[ERROR] VeraCrypt failed for {name}: {res.stderr or res.stdout}")
    else:
        print(f"{Fore.YELLOW}[INFO] VeraCrypt binary not installed yet. Download from {VERACRYPT_GITHUB_URL}.")

    # Windows Hello recognition registration
    hello_registered = False
    hello_status = WindowsHelloBridge.check_support()
    print(f"{Fore.BLUE}[WINDOWS HELLO] {hello_status.message}")
    if hello_status.supported and WindowsHelloBridge.is_windows():
        reg = input("Register this USB-Key with Windows Hello now? [Y/n]: ").strip().lower()
        if reg != "n":
            reg_res = WindowsHelloBridge.register_usb_key(drive_path)
            hello_registered = reg_res.registered
            print(f"{Fore.GREEN if hello_registered else Fore.YELLOW}[WINDOWS HELLO] {reg_res.message}")

    dev_key = input(f"Link to Device ID (or press Enter to use '{drive_path}'): ").strip() or drive_path
    store.set_drive_storage(
        device_id=dev_key,
        allocation_dict=allocation.to_dict(),
        sealed_veracrypt_password=sealed_pw,
        volume_paths=volume_paths,
        hello_registered=hello_registered,
    )
    print(f"{Fore.GREEN}[SUCCESS] Saved 256-char VeraCrypt configuration (sealed) for {dev_key}.")


def main() -> None:
    store = ConfigStore()
    engine = SecurityEngine(store)

    print(f"{Fore.CYAN}=== USB-Key v{__version__} Configuration ({platform.system()}) ===")
    print(f"Config store: {store.config_path}")

    if not store.data.get("pin"):
        print(f"\n{Fore.YELLOW}[SETUP] No PIN configured yet. Let's set your local PIN first.")
        prompt_new_pin(store)
    else:
        if not authenticate_admin(store):
            sys.exit(1)

    while True:
        print(
            f"\n{Fore.BLUE}Menu ({store.device_count()}/{MAX_DEVICES} devices enrolled):\n"
            "  1. List authorized & revoked USB devices\n"
            "  2. Enroll a new USB device (15s Enter hold)\n"
            "  3. Remove an authorized USB device\n"
            "  4. Change PIN\n"
            "  5. Configure Biometrics (Fingerprint / Face ID)\n"
            "  6. Manage External Keys (Facebook / Google / GitHub / TOTP)\n"
            "  7. View security & attack log\n"
            "  8. Unrevoke a blocklisted device\n"
            "  9. Enable autostart on login\n"
            " 10. Configure Drive-Only Storage, VeraCrypt (256-char) & Windows Hello\n"
            "  0. Exit"
        )
        choice = input("Select an option: ").strip()
        if choice == "1":
            show_devices(store)
        elif choice == "2":
            enroll_usb_cli(store, engine)
        elif choice == "3":
            show_devices(store)
            dev_id = input("Enter exact Device ID to remove (blank to cancel): ").strip()
            if dev_id and store.remove_device(dev_id):
                print(f"{Fore.GREEN}[SUCCESS] Removed {dev_id}.")
            elif dev_id:
                print(f"{Fore.RED}[ERROR] Device ID not found.")
        elif choice == "4":
            prompt_new_pin(store)
        elif choice == "5":
            manage_biometrics(store)
        elif choice == "6":
            manage_external_keys(store)
        elif choice == "7":
            print(f"\n{Fore.BLUE}=== Recent Security Events ===")
            for entry in store.data.get("security_log", [])[-20:]:
                print(f"  {entry.get('timestamp')} | {entry.get('event')} | {entry}")
        elif choice == "8":
            show_devices(store)
            dev_id = input("Enter exact revoked Device ID to unblock (blank to cancel): ").strip()
            if dev_id and store.unrevoke_device(dev_id):
                print(f"{Fore.GREEN}[SUCCESS] Unrevoked {dev_id}.")
            elif dev_id:
                print(f"{Fore.RED}[ERROR] Device ID not in blocklist.")
        elif choice == "9":
            configure_autostart()
        elif choice == "10":
            configure_drive_storage_and_veracrypt(store)
        elif choice == "0":
            break
        else:
            print(f"{Fore.YELLOW}Unknown option.")


if __name__ == "__main__":
    main()
