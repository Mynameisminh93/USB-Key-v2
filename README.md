# USB-Key Security System (v2)

Turn up to **10 standard USB drives** into hardware-bound security keys across **Windows, Linux, and macOS**.

## What's New in v2

- **Hardware-Bound Cryptographic Keys**:
  - Replaces the old hardcoded `"my_secret_key"` and drive-letter check with a 256-bit random keyfile (`.usbkey_v2.json`) bound via **HMAC-SHA256** to each USB device's hardware `device_id` and `model`.
  - Drive-letter / mount-point independent detection.
  - Local PIN hashed with salted **scrypt** (`hashlib.scrypt`) and verified in constant time with exponential brute-force backoff.
- **Up to 10 Authorized USB Devices**:
  - Tracks `device_id`, `model`, `label`, `auth_methods`, and `last_seen` in a local JSON registry (`%APPDATA%\USB-Key\config.json`, `~/Library/Application Support/USB-Key/config.json`, or `~/.config/usb-key/config.json`).
- **Hot-Plug Enrollment (15-Second Enter Hold, Unlocked Only)**:
  - Plugging in a new USB device **while the system is unlocked** prompts you to **hold the `Enter` key continuously for 15 seconds** (releasing early resets the timer).
  - Enrollment is strictly blocked while the system is locked.
- **Automatic Attack Detection & Device Blocklisting**:
  - Detects PIN brute-force attacks, tampered keyfiles, and cloned/spoofed keyfiles copied to unauthorized USB drives.
  - Automatically **removes** the offending device from the authorized list, adds it to `revoked_devices`, **stops responding to that device completely**, logs the incident, and locks the workstation using native OS locking (`LockWorkStation`, `CGSession`/`pmset`, or `loginctl`/`xdg-screensaver`).
- **Multi-Factor & External Keys**:
  - **PIN** (salted `scrypt`)
  - **OS Biometrics & Windows Hello**: Recognized by Windows Hello (`KeyCredentialManager` + `UserConsentVerifier` for Fingerprint / Face ID / Windows Hello PIN + DPAPI key sealing), macOS Touch ID, and Linux `fprintd`.
  - **External Account Keys**: Encrypted vault for **Facebook**, **Google**, **GitHub** (OAuth2 PKCE helper + RFC 6238 TOTP 2FA secret keys), and custom recovery tokens.
- **Drive-Only Storage Allocation & VeraCrypt (256-Character Password)**:
  - Stores data strictly inside the USB drive path typed by the user:
    - **Odd GB capacity**: allocates **3 GB** from half of the drive for `install_data`, and the remaining capacity for `store_data`.
    - **Even GB capacity**: allocates **2 GB** for `store_data`, and splits the remaining capacity equally into two halves: `keys` and `backup_keys`.
  - Uses [VeraCrypt](https://github.com/veracrypt/VeraCrypt) CLI with a cryptographically generated **256-character password** sealed via Windows Hello / DPAPI.
- **Windows `.exe` Installer**:
  - Built automatically via GitHub Actions (`windows-latest`) using PyInstaller + Inno Setup (`USB-Key-Setup.exe`).

## Installation

### Windows Installer (`.exe`)
Download **`USB-Key-Setup.exe`** from the GitHub Actions workflow artifacts or GitHub Releases, or build it locally on Windows:
```powershell
pip install -r requirements.txt pyinstaller
python build_installer.py
```

### From Source (Windows / Linux / macOS)
```bash
pip install -r requirements.txt
```

## Usage

### 1. Configure PIN, Devices, Drive Storage, VeraCrypt, Biometrics & External Keys

```bash
python config.py
```

### 2. Run the Background Monitor

```bash
python usbkey.py
# Or without GUI/tray:
python usbkey.py --headless
```

### 3. Run Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
