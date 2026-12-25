# USB-Key Security System (v2.6.0)

[![Build Windows .exe Installer](https://github.com/Mynameisminh93/USB-Key-v2/actions/workflows/build-windows-exe.yml/badge.svg)](https://github.com/Mynameisminh93/USB-Key-v2/actions/workflows/build-windows-exe.yml)
[![Latest Release](https://img.shields.io/github/v/release/Mynameisminh93/USB-Key-v2?label=Download%20USB-Key-Setup.exe)](https://github.com/Mynameisminh93/USB-Key-v2/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Turn a standard USB flash drive into a **hardware-bound, VeraCrypt-encrypted, Windows Hello-recognized security key** accessible across **up to 10 host computers** (Windows, Linux, macOS).

---

## Architecture Overview

```mermaid
flowchart TD
    USB["USB Drive (Hardware ID + Model + 256-bit HMAC Keyfile)"] --> Auth["Security Engine & 10-Host-PC Registry"]
    Auth --> Hello["Windows Hello / Touch ID / fprintd / Salted scrypt PIN"]
    Auth --> Attack["Attack Detection (Brute Force / Tamper / Spoof / BadUSB)"]
    Attack -->|Auto-Revoke| Block["Blocklist & Zero Response + Force Dismount + OS Lock + Alerts"]
    Hello -->|Unlocked| Mount["Auto-Mount VeraCrypt (256-Char Password) + Odd/Even Drive Storage"]
    Mount --> Vault["Password Vault, File Locker, Seed Vault, SSH Agent, Browser Extension"]
    Mount --> Enroll["15-Second Enter Hold -> Enroll New Host PC (up to 10)"]
```

---

## Drive-Only Storage Allocation (Odd vs. Even GB)

USB-Key stores encrypted data **strictly inside the USB drive path you specify**:

| Drive Capacity (Whole GB) | Allocation Formula | Folders / VeraCrypt `.hc` Containers |
| :--- | :--- | :--- |
| **Odd GB** (e.g., `15 GB`, `31 GB`) | **3 GB** from half -> `install_data`; remainder (`total - 3 GB`) -> `store_data` | `USBKeyStorage/install_data/`, `USBKeyStorage/store_data/` |
| **Even GB** (e.g., `16 GB`, `32 GB`, `64 GB`) | **2 GB** -> `store_data`; remaining (`total - 2 GB`) split **50/50** -> `keys` & `backup_keys` | `USBKeyStorage/store_data/`, `USBKeyStorage/keys/`, `USBKeyStorage/backup_keys/` |

All encrypted volumes are created with **[VeraCrypt](https://github.com/veracrypt/VeraCrypt)** using a cryptographically random **256-character password** sealed via **Windows Hello / DPAPI** (or AEAD on Linux/macOS).

---

## Complete Feature Suite (v2.0 – v2.6)

- **10 Host Devices (PCs/Laptops) & 15-Second Enter-Hold Enrollment**: One USB key can authorize up to **10 host PCs** (`host_id` + `model`). New devices can **only** be added while unlocked by holding **`Enter` continuously for 15 seconds**.
- **Automatic Attack Detection & Zero Response**: Detects PIN brute force, tampered/cloned keyfiles, and rogue BadUSB devices; automatically revokes and blocklists the offending device, stops responding to it completely, force-dismounts VeraCrypt, clears `ssh-agent`, locks the OS, and dispatches desktop/Discord/Telegram/webcam alerts.
- **Multi-Factor Authentication**: Salted `scrypt` PIN, **Windows Hello** (Fingerprint / Face ID / Hello PIN), macOS Touch ID, Linux `fprintd`, plus **Two-Key (M-of-N) Quorum Mode**.
- **Plausible Deniability & Panic Protection**: **Decoy PIN** (opens a believable fake vault), **Duress PIN** (silent lockdown + alert), **Wipe PIN / Self-Destruct** (multi-pass secure file shredder), and **Dead Man's Switch**.
- **Vaults & Productivity**: Built-in **Password Manager**, **Encrypted File Locker**, **Crypto Wallet Seed Phrase & Notes Vault**, **Chrome/Edge/Firefox Native Messaging Extension**, **FIDO2 Passkeys & Ed25519 SSH Agent**, **External Keys** (Facebook/Google/GitHub OAuth2 PKCE + TOTP with 20s clipboard auto-clear), and **Auto-Encrypt PC Folder Guard**.
- **Resilience & Forensics**: **Shamir's Secret Sharing (M-of-N)**, **PNG Steganography Keyfile Mode**, **Tamper-Evident SHA-256 Hash-Chained Audit Log**, **USB-to-USB Backup Cloning**, **Zero-Knowledge Cloud Backup**, **Scheduled Auto-Backups & Key Rotation Reminders**, **Offline Encrypted QR Transfer**, **USB Drive Health Monitor**, **Password Strength Auditor**, and **Hardware File Signing**.
- **Desktop GUI, Power CLI & Portable Mode**: 6-tab **Desktop Dashboard** (`EN / VI`, Dark/Light theme), **Power CLI** (`usbkey_cli.py`), and **`--portable` Zero-Trace Mode**.

---

## Installation / Cài Đặt

### Windows `.exe` Installer (Khuyên Dùng)
1. Download **`USB-Key-Setup.exe`** from **[GitHub Releases](https://github.com/Mynameisminh93/USB-Key-v2/releases/latest)**.
2. Run the installer — it installs `USB-Key-Dashboard.exe`, `USB-Key.exe`, and `USB-Key-Config.exe`, checks for VeraCrypt, and optionally registers a hardened Windows Service.

### From Source (Windows / Linux / macOS)
```bash
git clone https://github.com/Mynameisminh93/USB-Key-v2.git
cd USB-Key-v2
pip install -r requirements.txt
```

### Quick Start / Hướng Dẫn Nhanh
```bash
# 1. Launch Modern Desktop Dashboard (EN / Tiếng Việt)
python usbkey_gui.py

# 2. Portable Zero-Trace Mode (stores config strictly on USB drive)
python usbkey_gui.py --portable

# 3. Run Background Security Monitor
python usbkey.py

# 4. Power CLI Commands
python usbkey_cli.py status
python usbkey_cli.py lock
python usbkey_cli.py health E:\
python usbkey_cli.py totp facebook
```

### Run Full Test Suite
```bash
python -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](LICENSE).
