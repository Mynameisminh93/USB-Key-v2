"""Build standalone Windows executables and USB-Key-Setup.exe installer.

Builds:
- dist/USB-Key.exe            (Background monitor & tray)
- dist/USB-Key-Dashboard.exe  (Modern Desktop GUI Dashboard)
- dist/USB-Key-Config.exe     (Interactive CLI Configuration)
- dist/installer/USB-Key-Setup.exe (Inno Setup Windows installer)
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys


ROOT = os.path.dirname(os.path.abspath(__file__))
ICON = os.path.join(ROOT, "icon.ico")
ISS_SCRIPT = os.path.join(ROOT, "installer", "USBKeySetup.iss")


def run(cmd: list[str]) -> None:
    print(">>", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)


def build_executables() -> None:
    pyinstaller = [sys.executable, "-m", "PyInstaller"]
    common = [
        "--noconfirm",
        "--clean",
        "--onefile",
        f"--icon={ICON}",
        "--add-data", f"{ICON}{os.pathsep}.",
    ]
    # 1. Background monitor (GUI / tray, no console window)
    run(pyinstaller + common + ["--windowed", "--name", "USB-Key", "usbkey.py"])
    # 2. Modern Desktop GUI Dashboard
    run(pyinstaller + common + ["--windowed", "--name", "USB-Key-Dashboard", "usbkey_gui.py"])
    # 3. Interactive CLI configuration utility
    run(pyinstaller + common + ["--console", "--name", "USB-Key-Config", "config.py"])


def build_inno_installer() -> None:
    if platform.system().lower() != "windows":
        print("Skipping Inno Setup (.exe installer) on non-Windows OS.")
        return
    iscc = (
        shutil.which("iscc")
        or r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
        or r"C:\Program Files\Inno Setup 6\ISCC.exe"
    )
    if not os.path.exists(iscc):
        raise FileNotFoundError(
            "Inno Setup (ISCC.exe) not found. Install Inno Setup 6 to build USB-Key-Setup.exe."
        )
    run([iscc, ISS_SCRIPT])


def main() -> None:
    build_executables()
    build_inno_installer()
    print("\nBuild complete! Check dist/ and dist/installer/USB-Key-Setup.exe")


if __name__ == "__main__":
    main()
