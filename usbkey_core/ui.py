"""Thread-safe Tkinter dialogs for USB-Key v2.

Provides:
- 15-second continuous Enter-key hold enrollment dialog (only invoked when unlocked)
- Unlock dialog supporting PIN + OS Biometrics (Fingerprint / Face ID)
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable, Optional, Tuple

from . import ENROLL_HOLD_SECONDS
from .platform_usb import USBDevice
from .security import HoldTimer


def prompt_hold_enter_to_enroll(
    device: USBDevice,
    hold_seconds: float = ENROLL_HOLD_SECONDS,
) -> Optional[HoldTimer]:
    """Open a modal dialog requiring the user to hold Enter continuously for 15 seconds.

    Returns the completed HoldTimer if confirmed, or None if cancelled/closed.
    """
    timer = HoldTimer(required_seconds=hold_seconds)
    result: dict[str, Optional[HoldTimer]] = {"timer": None}

    root = tk.Tk()
    root.title("USB-Key — Enroll New USB Device")
    root.geometry("480x260")
    root.resizable(False, False)
    root.attributes("-topmost", True)
    root.configure(bg="#1e1e24")

    header = tk.Label(
        root,
        text="New USB Device Detected (System Unlocked)",
        font=("Helvetica", 13, "bold"),
        fg="#ffffff",
        bg="#1e1e24",
    )
    header.pack(pady=(16, 6))

    info = tk.Label(
        root,
        text=f"Model: {device.model}\nDevice ID: {device.device_id}\nMount: {device.mount_point}",
        font=("Helvetica", 10),
        fg="#c8ccd4",
        bg="#1e1e24",
        justify="center",
    )
    info.pack(pady=(0, 12))

    instructions = tk.Label(
        root,
        text=f"Hold ENTER continuously for {hold_seconds:.0f} seconds to enroll this key.\n"
             f"Releasing early resets the timer. Press ESC to cancel.",
        font=("Helvetica", 10),
        fg="#f5c542",
        bg="#1e1e24",
        justify="center",
    )
    instructions.pack(pady=(0, 10))

    progress = ttk.Progressbar(root, orient="horizontal", length=380, mode="determinate", maximum=hold_seconds)
    progress.pack(pady=(4, 6))

    status_var = tk.StringVar(value=f"0.0 / {hold_seconds:.0f}s — Press and hold ENTER")
    status_lbl = tk.Label(root, textvariable=status_var, font=("Helvetica", 10, "bold"), fg="#7ee787", bg="#1e1e24")
    status_lbl.pack(pady=(2, 10))

    # Track key-release debounce (Linux X11 emits synthetic KeyRelease+KeyPress on key repeat)
    release_job: list[Optional[str]] = [None]

    def on_enter_press(_event=None):
        if release_job[0] is not None:
            root.after_cancel(release_job[0])
            release_job[0] = None
        timer.press()

    def _confirm_release():
        release_job[0] = None
        timer.release()

    def on_enter_release(_event=None):
        if release_job[0] is None:
            release_job[0] = root.after(80, _confirm_release)

    def on_cancel(_event=None):
        result["timer"] = None
        root.destroy()

    def tick():
        if not root.winfo_exists():
            return
        elapsed = timer.elapsed()
        progress["value"] = elapsed
        if timer.is_complete():
            status_var.set("Hold complete! Enrolling USB device...")
            result["timer"] = timer
            root.after(150, root.destroy)
            return
        if elapsed > 0:
            status_var.set(f"{elapsed:.1f} / {hold_seconds:.0f}s — Keep holding ENTER...")
        else:
            status_var.set(f"0.0 / {hold_seconds:.0f}s — Press and hold ENTER")
        root.after(50, tick)

    root.bind("<KeyPress-Return>", on_enter_press)
    root.bind("<KeyRelease-Return>", on_enter_release)
    root.bind("<KeyPress-KP_Enter>", on_enter_press)
    root.bind("<KeyRelease-KP_Enter>", on_enter_release)
    root.bind("<Escape>", on_cancel)
    root.protocol("WM_DELETE_WINDOW", on_cancel)
    root.focus_force()
    root.after(50, tick)
    root.mainloop()
    return result["timer"]


def prompt_unlock_dialog(
    device: USBDevice,
    biometrics_enabled: bool,
    on_pin_submit: Callable[[str], Tuple[bool, str, bool]],
    on_biometric_submit: Optional[Callable[[], Tuple[bool, str]]] = None,
) -> Tuple[bool, bool]:
    """Prompt user to unlock with PIN or OS Biometrics (Fingerprint / Face ID).

    Returns (unlocked, attack_triggered).
    """
    outcome = {"unlocked": False, "attack": False}

    root = tk.Tk()
    root.title("USB-Key Authentication")
    root.geometry("420x260")
    root.resizable(False, False)
    root.attributes("-topmost", True)
    root.configure(bg="#1e1e24")

    tk.Label(
        root,
        text="USB-Key Detected — Verify Identity",
        font=("Helvetica", 13, "bold"),
        fg="#ffffff",
        bg="#1e1e24",
    ).pack(pady=(16, 4))

    tk.Label(
        root,
        text=f"{device.model}",
        font=("Helvetica", 10),
        fg="#a0a8b8",
        bg="#1e1e24",
    ).pack(pady=(0, 10))

    pin_entry = tk.Entry(
        root,
        font=("Helvetica", 15),
        show="*",
        relief="flat",
        bg="#2e313d",
        fg="#ffffff",
        insertbackground="#ffffff",
        justify="center",
    )
    pin_entry.pack(pady=(4, 8), ipadx=10, ipady=6)
    pin_entry.focus_set()

    msg_var = tk.StringVar(value="Enter your PIN to unlock.")
    tk.Label(root, textvariable=msg_var, font=("Helvetica", 9), fg="#f5c542", bg="#1e1e24").pack(pady=(0, 10))

    def handle_pin(_event=None):
        pin = pin_entry.get()
        pin_entry.delete(0, tk.END)
        ok, msg, attack = on_pin_submit(pin)
        msg_var.set(msg)
        if ok:
            outcome["unlocked"] = True
            root.destroy()
        elif attack:
            outcome["attack"] = True
            root.after(1200, root.destroy)

    btn_frame = tk.Frame(root, bg="#1e1e24")
    btn_frame.pack(pady=4)

    tk.Button(
        btn_frame,
        text="Unlock with PIN",
        command=handle_pin,
        font=("Helvetica", 11, "bold"),
        bg="#2ea043",
        fg="#ffffff",
        relief="flat",
        padx=12,
        pady=5,
    ).pack(side="left", padx=6)

    if biometrics_enabled and on_biometric_submit is not None:
        def handle_bio():
            msg_var.set("Waiting for Fingerprint / Face ID...")
            root.update_idletasks()
            ok, msg = on_biometric_submit()
            msg_var.set(msg)
            if ok:
                outcome["unlocked"] = True
                root.destroy()

        tk.Button(
            btn_frame,
            text="Fingerprint / Face ID",
            command=handle_bio,
            font=("Helvetica", 11, "bold"),
            bg="#1f6feb",
            fg="#ffffff",
            relief="flat",
            padx=12,
            pady=5,
        ).pack(side="left", padx=6)

    root.bind("<Return>", handle_pin)
    root.focus_force()
    root.mainloop()
    return outcome["unlocked"], outcome["attack"]
