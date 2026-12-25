"""Modern Desktop GUI Dashboard for USB-Key v2.1 (Windows, Linux, macOS).

Tabs:
1. Devices (up to 10 authorized USB keys + revoked blocklist + 15s Enter-hold enrollment)
2. Drive Storage & VeraCrypt (odd/even GB visualizer, 256-char password, Windows Hello mount/dismount)
3. Keys, SSH & Recovery (Facebook/Google/GitHub TOTP + 20s clipboard auto-clear, Ed25519 SSH, backup sync, recovery sheet)
4. Security, Duress & Alerts (live attack log, Duress PIN, inactivity timeout, Discord/Telegram webhooks, Dark/Light theme)
"""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Dict

from usbkey_core import ENROLL_HOLD_SECONDS, MAX_DEVICES, __version__
from usbkey_core.alerts import AlertDispatcher
from usbkey_core.auth_providers import ExternalKeyVault, generate_totp_code
from usbkey_core.automount import AutoMountManager
from usbkey_core.drive_storage import (
    calculate_drive_allocation,
    generate_veracrypt_password,
    initialize_drive_layout,
)
from usbkey_core.fido_ssh import PasskeyManager, SSHKeyAgentBridge
from usbkey_core.hardening import DuressPinManager, copy_with_auto_clear
from usbkey_core.platform_usb import list_usb_devices
from usbkey_core.recovery import RecoveryManager
from usbkey_core.security import SecurityEngine
from usbkey_core.storage import ConfigStore
from usbkey_core.ui import prompt_hold_enter_to_enroll
from usbkey_core.windows_hello import WindowsHelloBridge

THEMES: Dict[str, Dict[str, str]] = {
    "dark": {
        "bg": "#161922",
        "panel": "#1f2430",
        "fg": "#eef1f6",
        "muted": "#9aa4b8",
        "accent": "#2f81f7",
        "success": "#2ea043",
        "danger": "#da3633",
        "warn": "#d29922",
    },
    "light": {
        "bg": "#f4f6f9",
        "panel": "#ffffff",
        "fg": "#1f2328",
        "muted": "#57606a",
        "accent": "#0969da",
        "success": "#1a7f37",
        "danger": "#cf222e",
        "warn": "#9a6700",
    },
}


class USBKeyDashboard(tk.Tk):
    def __init__(self, store: ConfigStore | None = None) -> None:
        super().__init__()
        self.store = store or ConfigStore()
        self.engine = SecurityEngine(self.store)
        self.automount = AutoMountManager(self.store)
        self.recovery = RecoveryManager(self.store)
        self.alerts = AlertDispatcher(self.store)
        self.vault = ExternalKeyVault(self.store)
        self.passkeys = PasskeyManager(self.store)
        self.duress = DuressPinManager(self.store)
        self.theme_name = "dark"

        self.title(f"USB-Key Security Dashboard v{__version__}")
        self.geometry("940x640")
        self.minsize(820, 560)

        self._build_header()
        self._build_tabs()
        self._apply_theme()
        self.refresh_all()

    def _c(self, key: str) -> str:
        return THEMES[self.theme_name][key]

    def _build_header(self) -> None:
        self.header = tk.Frame(self, height=54)
        self.header.pack(fill="x", padx=14, pady=(10, 6))
        self.title_lbl = tk.Label(
            self.header,
            text=f"USB-Key v{__version__} — Hardware Security Dashboard",
            font=("Helvetica", 15, "bold"),
        )
        self.title_lbl.pack(side="left")

        self.status_lbl = tk.Label(self.header, text="", font=("Helvetica", 10))
        self.status_lbl.pack(side="left", padx=16)

        self.theme_btn = tk.Button(self.header, text="Toggle Light/Dark", command=self.toggle_theme, relief="flat", padx=10, pady=4)
        self.theme_btn.pack(side="right")

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(0, 14))

        self.tab_devices = tk.Frame(self.notebook)
        self.tab_storage = tk.Frame(self.notebook)
        self.tab_keys = tk.Frame(self.notebook)
        self.tab_security = tk.Frame(self.notebook)

        self.notebook.add(self.tab_devices, text="  Devices (10)  ")
        self.notebook.add(self.tab_storage, text="  Drive Storage & VeraCrypt  ")
        self.notebook.add(self.tab_keys, text="  Keys, SSH & Recovery  ")
        self.notebook.add(self.tab_security, text="  Security & Alerts  ")

        self._build_devices_tab()
        self._build_storage_tab()
        self._build_keys_tab()
        self._build_security_tab()

    # --- Tab 1: Devices ---
    def _build_devices_tab(self) -> None:
        cols = ("status", "label", "model", "device_id", "last_seen")
        self.dev_tree = ttk.Treeview(self.tab_devices, columns=cols, show="headings", height=16)
        for col, heading, width in (
            ("status", "Status", 95),
            ("label", "Label", 140),
            ("model", "Model", 180),
            ("device_id", "Device ID", 280),
            ("last_seen", "Last Seen / Reason", 200),
        ):
            self.dev_tree.heading(col, text=heading)
            self.dev_tree.column(col, width=width)
        self.dev_tree.pack(fill="both", expand=True, padx=12, pady=10)

        bar = tk.Frame(self.tab_devices)
        bar.pack(fill="x", padx=12, pady=(0, 12))
        tk.Button(bar, text="Refresh", command=self.refresh_devices, padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(bar, text="Enroll New USB (15s Enter Hold)", command=self.enroll_new_usb, bg="#2ea043", fg="white", relief="flat", padx=12, pady=5).pack(side="left", padx=4)
        tk.Button(bar, text="Remove Selected", command=self.remove_selected_device, bg="#da3633", fg="white", relief="flat", padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(bar, text="Unrevoke Selected", command=self.unrevoke_selected_device, padx=10, pady=5).pack(side="left", padx=4)

    # --- Tab 2: Drive Storage & VeraCrypt ---
    def _build_storage_tab(self) -> None:
        form = tk.Frame(self.tab_storage)
        form.pack(fill="x", padx=16, pady=12)

        tk.Label(form, text="USB Drive Path:").grid(row=0, column=0, sticky="w", pady=4)
        self.drive_path_var = tk.StringVar()
        tk.Entry(form, textvariable=self.drive_path_var, width=42).grid(row=0, column=1, padx=8, pady=4)
        tk.Button(form, text="Browse...", command=self._browse_drive).grid(row=0, column=2, padx=4)

        tk.Label(form, text="Drive Capacity (whole GB):").grid(row=1, column=0, sticky="w", pady=4)
        self.drive_gb_var = tk.StringVar(value="16")
        tk.Entry(form, textvariable=self.drive_gb_var, width=14).grid(row=1, column=1, sticky="w", padx=8, pady=4)
        tk.Button(form, text="Preview Odd/Even Layout", command=self.preview_storage_layout, bg="#2f81f7", fg="white", relief="flat", padx=10, pady=4).grid(row=1, column=2, padx=4)

        self.storage_canvas = tk.Canvas(self.tab_storage, height=110, bg="#1f2430", highlightthickness=0)
        self.storage_canvas.pack(fill="x", padx=16, pady=8)

        self.storage_summary = tk.Label(self.tab_storage, text="Enter drive path and whole GB capacity to preview.", font=("Helvetica", 10))
        self.storage_summary.pack(padx=16, pady=4, anchor="w")

        actions = tk.Frame(self.tab_storage)
        actions.pack(fill="x", padx=16, pady=12)
        tk.Button(actions, text="Initialize Drive & Seal 256-Char VeraCrypt Key", command=self.init_drive_storage, bg="#2ea043", fg="white", relief="flat", padx=12, pady=6).pack(side="left", padx=4)
        tk.Button(actions, text="Mount All (Windows Hello)", command=self.mount_all_volumes, bg="#2f81f7", fg="white", relief="flat", padx=12, pady=6).pack(side="left", padx=4)
        tk.Button(actions, text="Force Dismount All", command=self.dismount_all_volumes, bg="#da3633", fg="white", relief="flat", padx=12, pady=6).pack(side="left", padx=4)

    # --- Tab 3: Keys, SSH & Recovery ---
    def _build_keys_tab(self) -> None:
        self.keys_tree = ttk.Treeview(self.tab_keys, columns=("provider", "label", "key_id"), show="headings", height=10)
        for col, title, w in (("provider", "Provider", 130), ("label", "Account Label", 240), ("key_id", "Key ID", 280)):
            self.keys_tree.heading(col, text=title)
            self.keys_tree.column(col, width=w)
        self.keys_tree.pack(fill="both", expand=True, padx=12, pady=10)

        row1 = tk.Frame(self.tab_keys)
        row1.pack(fill="x", padx=12, pady=4)
        tk.Button(row1, text="Add External Key (FB/Google/GitHub/TOTP)", command=self.add_external_key_gui, bg="#2f81f7", fg="white", relief="flat", padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(row1, text="Copy TOTP (20s Auto-Clear)", command=self.copy_selected_totp, bg="#2ea043", fg="white", relief="flat", padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(row1, text="Generate Ed25519 SSH Key", command=self.generate_ssh_key_gui, padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(row1, text="Clear ssh-agent", command=self.clear_ssh_agent_gui, padx=10, pady=5).pack(side="left", padx=4)

        row2 = tk.Frame(self.tab_keys)
        row2.pack(fill="x", padx=12, pady=(4, 12))
        tk.Button(row2, text="Sync keys -> backup_keys", command=self.sync_backup_keys_gui, padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(row2, text="Generate & Export Recovery Sheet (.html)", command=self.export_recovery_sheet_gui, bg="#d29922", fg="white", relief="flat", padx=12, pady=5).pack(side="left", padx=4)

    # --- Tab 4: Security & Alerts ---
    def _build_security_tab(self) -> None:
        controls = tk.Frame(self.tab_security)
        controls.pack(fill="x", padx=12, pady=10)
        tk.Button(controls, text="Set Duress PIN", command=self.set_duress_pin_gui, bg="#da3633", fg="white", relief="flat", padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(controls, text="Configure Webhook / Telegram Alerts", command=self.configure_alerts_gui, bg="#2f81f7", fg="white", relief="flat", padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(controls, text="Send Test Alert", command=self.send_test_alert, padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(controls, text="Refresh Log", command=self.refresh_log, padx=10, pady=5).pack(side="right", padx=4)

        self.log_text = tk.Text(self.tab_security, height=20, font=("Courier", 9), state="disabled")
        self.log_text.pack(fill="both", expand=True, padx=12, pady=(0, 12))

    # --- Actions ---
    def _apply_theme(self) -> None:
        bg, fg = self._c("bg"), self._c("fg")
        self.configure(bg=bg)
        self.header.configure(bg=bg)
        self.title_lbl.configure(bg=bg, fg=fg)
        self.status_lbl.configure(bg=bg, fg=self._c("muted"))
        for tab in (self.tab_devices, self.tab_storage, self.tab_keys, self.tab_security):
            tab.configure(bg=bg)
        self.storage_canvas.configure(bg=self._c("panel"))
        self.storage_summary.configure(bg=bg, fg=fg)
        self.log_text.configure(bg=self._c("panel"), fg=fg)

    def toggle_theme(self) -> None:
        self.theme_name = "light" if self.theme_name == "dark" else "dark"
        self._apply_theme()

    def refresh_all(self) -> None:
        self.status_lbl.config(text=f"Enrolled: {self.store.device_count()}/{MAX_DEVICES} | Revoked: {len(self.store.revoked_devices())}")
        self.refresh_devices()
        self.refresh_keys()
        self.refresh_log()

    def refresh_devices(self) -> None:
        for item in self.dev_tree.get_children():
            self.dev_tree.delete(item)
        for rec in self.store.active_devices().values():
            self.dev_tree.insert("", "end", values=("ACTIVE", rec["label"], rec["model"], rec["device_id"], rec.get("last_seen", "")))
        for rec in self.store.revoked_devices().values():
            self.dev_tree.insert("", "end", values=("REVOKED", "-", rec["model"], rec["device_id"], rec.get("reason", "")))

    def enroll_new_usb(self) -> None:
        devices = list_usb_devices()
        candidates = [d for d in devices if not self.store.is_registered(d.device_id) and not self.store.is_revoked(d.device_id)]
        if not candidates:
            messagebox.showinfo("Enroll USB", "No new unregistered USB mass-storage drives detected.")
            return
        dev = candidates[0]
        timer = prompt_hold_enter_to_enroll(dev, hold_seconds=ENROLL_HOLD_SECONDS)
        if timer and timer.is_complete():
            try:
                rec = self.engine.enroll_device(dev, is_unlocked=True, hold_timer=timer, require_hold=True)
                messagebox.showinfo("Enrolled", f"Enrolled {rec['model']} ({rec['device_id']}).")
                self.refresh_all()
            except Exception as exc:
                messagebox.showerror("Enrollment Failed", str(exc))

    def remove_selected_device(self) -> None:
        sel = self.dev_tree.selection()
        if not sel:
            return
        dev_id = self.dev_tree.item(sel[0])["values"][3]
        if self.store.remove_device(dev_id):
            self.refresh_all()

    def unrevoke_selected_device(self) -> None:
        sel = self.dev_tree.selection()
        if not sel:
            return
        dev_id = self.dev_tree.item(sel[0])["values"][3]
        if self.store.unrevoke_device(dev_id):
            self.refresh_all()

    def _browse_drive(self) -> None:
        path = filedialog.askdirectory(title="Select USB Drive")
        if path:
            self.drive_path_var.set(path)

    def preview_storage_layout(self) -> None:
        path = self.drive_path_var.get().strip() or "USB:"
        try:
            gb = int(self.drive_gb_var.get().strip())
            alloc = calculate_drive_allocation(path, gb)
        except ValueError as exc:
            messagebox.showerror("Invalid Capacity", str(exc))
            return

        self.storage_canvas.delete("all")
        w = max(600, self.storage_canvas.winfo_width() - 24)
        x = 12
        segments = (
            [("Install Data", alloc.install_data_gb, "#2f81f7"), ("Store Data", alloc.store_data_gb, "#2ea043")]
            if alloc.parity == "odd"
            else [
                ("Store Data", alloc.store_data_gb, "#2f81f7"),
                ("Keys", alloc.keys_gb, "#2ea043"),
                ("Backup Keys", alloc.backup_keys_gb, "#d29922"),
            ]
        )
        for label, size_gb, color in segments:
            seg_w = max(80, int((size_gb / alloc.total_gb) * w))
            self.storage_canvas.create_rectangle(x, 22, x + seg_w - 4, 86, fill=color, outline="")
            self.storage_canvas.create_text(x + seg_w // 2, 54, text=f"{label}\n{size_gb:.1f} GB", fill="white", font=("Helvetica", 10, "bold"))
            x += seg_w
        self.storage_summary.config(text=f"{alloc.parity.upper()} drive ({alloc.total_gb} GB) — VeraCrypt 256-char encrypted containers inside {alloc.drive_path}")

    def init_drive_storage(self) -> None:
        path = self.drive_path_var.get().strip()
        if not path or not os.path.isdir(path):
            messagebox.showerror("Drive Not Found", "Please enter or browse to an existing mounted USB drive path.")
            return
        try:
            alloc = calculate_drive_allocation(path, int(self.drive_gb_var.get().strip()))
        except ValueError as exc:
            messagebox.showerror("Invalid Capacity", str(exc))
            return
        paths = initialize_drive_layout(alloc)
        pw_256 = generate_veracrypt_password()
        sealed = WindowsHelloBridge.seal_veracrypt_password(self.store.master_secret, pw_256)
        vols = (
            {"install_data": os.path.join(paths["install_data"], "install_data.hc"), "store_data": os.path.join(paths["store_data"], "store_data.hc")}
            if alloc.parity == "odd"
            else {
                "store_data": os.path.join(paths["store_data"], "store_data.hc"),
                "keys": os.path.join(paths["keys"], "keys.hc"),
                "backup_keys": os.path.join(paths["backup_keys"], "backup_keys.hc"),
            }
        )
        self.store.set_drive_storage(path, alloc.to_dict(), sealed, vols, hello_registered=WindowsHelloBridge.is_windows())
        self.preview_storage_layout()
        self.refresh_log()
        messagebox.showinfo("Initialized", f"Drive-only layout & sealed 256-char VeraCrypt password saved for {path}.")

    def mount_all_volumes(self) -> None:
        drive_cfgs = self.store.data.get("drive_storage", {})
        if not drive_cfgs:
            messagebox.showinfo("Mount", "No VeraCrypt drive storage configured yet.")
            return
        msgs = []
        for dev_id in drive_cfgs:
            _ok, _targets, msg = self.automount.mount_device_volumes(dev_id, require_hello=True)
            msgs.append(f"{dev_id}: {msg}")
        messagebox.showinfo("VeraCrypt Mount", "\n".join(msgs))

    def dismount_all_volumes(self) -> None:
        dismounted = self.automount.force_dismount_all(reason="gui_manual")
        messagebox.showinfo("VeraCrypt Dismount", f"Force-dismounted {len(dismounted)} volume(s).")

    def refresh_keys(self) -> None:
        for item in self.keys_tree.get_children():
            self.keys_tree.delete(item)
        for rec in self.vault.list_keys():
            self.keys_tree.insert("", "end", values=(rec["provider"], rec["account_label"], rec["key_id"]))

    def add_external_key_gui(self) -> None:
        provider = simpledialog.askstring("Provider", "Provider (facebook, google, github, custom):", parent=self)
        if not provider:
            return
        label = simpledialog.askstring("Label", "Account label:", parent=self) or provider
        secret = simpledialog.askstring("Secret", "Paste Base32 TOTP secret or token:", show="*", parent=self)
        if not secret:
            return
        self.vault.import_key(provider, label, secret)
        self.refresh_keys()

    def copy_selected_totp(self) -> None:
        sel = self.keys_tree.selection()
        if not sel:
            return
        key_id = self.keys_tree.item(sel[0])["values"][2]
        secret = self.vault.reveal_key(key_id)
        if not secret:
            messagebox.showerror("Error", "Could not decrypt key.")
            return
        try:
            code = generate_totp_code(secret)
            copy_with_auto_clear(code, clear_after_seconds=20.0, tk_root=self)
            messagebox.showinfo("Copied", f"TOTP code {code} copied! Clipboard will auto-clear in 20 seconds.")
        except Exception as exc:
            messagebox.showerror("TOTP Error", f"Key is not valid Base32 TOTP: {exc}")

    def generate_ssh_key_gui(self) -> None:
        target = filedialog.askdirectory(title="Select directory (e.g. USBKeyStorage/keys) for Ed25519 SSH key")
        if not target:
            return
        try:
            priv, pub = SSHKeyAgentBridge.generate_ed25519_keypair(target)
            messagebox.showinfo("SSH Key Created", f"Private: {priv}\nPublic: {pub}")
        except Exception as exc:
            messagebox.showerror("SSH Error", str(exc))

    def clear_ssh_agent_gui(self) -> None:
        ok = SSHKeyAgentBridge.clear_ssh_agent()
        messagebox.showinfo("ssh-agent", "Cleared all keys from ssh-agent." if ok else "ssh-agent not running or unavailable.")

    def sync_backup_keys_gui(self) -> None:
        drive = filedialog.askdirectory(title="Select USB Drive Root (containing USBKeyStorage/keys)")
        if not drive:
            return
        try:
            count, manifest = self.recovery.sync_keys_to_backup(drive)
            messagebox.showinfo("Backup Synced", f"Synced {count} file(s) to backup_keys.\nManifest: {manifest}")
            self.refresh_log()
        except Exception as exc:
            messagebox.showerror("Backup Failed", str(exc))

    def export_recovery_sheet_gui(self) -> None:
        out = filedialog.asksaveasfilename(defaultextension=".html", initialfile="USBKey_Recovery_Sheet.html", title="Save Printable Recovery Sheet")
        if not out:
            return
        code = self.recovery.create_recovery_code()
        path = self.recovery.export_recovery_sheet(code, out)
        self.refresh_log()
        messagebox.showinfo("Recovery Sheet Exported", f"Saved printable recovery sheet to:\n{path}\n\nPrint and store it safely!")

    def set_duress_pin_gui(self) -> None:
        pin = simpledialog.askstring("Duress PIN", "Enter a 6+ character Duress (panic) PIN:", show="*", parent=self)
        if not pin:
            return
        try:
            self.duress.set_duress_pin(pin)
            messagebox.showinfo("Duress PIN Set", "Duress PIN configured. Entering it will silently dismount, alert, and lock.")
            self.refresh_log()
        except ValueError as exc:
            messagebox.showerror("Invalid PIN", str(exc))

    def configure_alerts_gui(self) -> None:
        webhook = simpledialog.askstring("Webhook URL", "Discord / Custom Webhook URL (blank to skip):", parent=self) or ""
        tg_token = simpledialog.askstring("Telegram Bot Token", "Telegram Bot Token (blank to skip):", parent=self) or ""
        tg_chat = simpledialog.askstring("Telegram Chat ID", "Telegram Chat ID (blank to skip):", parent=self) or ""
        self.alerts.configure(webhook_url=webhook, telegram_bot_token=tg_token, telegram_chat_id=tg_chat)
        self.refresh_log()
        messagebox.showinfo("Alerts Saved", "Intrusion alert configuration updated.")

    def send_test_alert(self) -> None:
        self.alerts.dispatch_intrusion_alert("USB-Key Test Alert", "Intrusion alert pipeline is active.", device_id="TEST")
        messagebox.showinfo("Test Sent", "Test intrusion alert dispatched.")

    def refresh_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", tk.END)
        for entry in reversed(self.store.data.get("security_log", [])[-50:]):
            self.log_text.insert(tk.END, f"{entry.get('timestamp')} | {entry.get('event')} | {entry}\n")
        self.log_text.configure(state="disabled")


def main() -> None:
    app = USBKeyDashboard()
    app.mainloop()


if __name__ == "__main__":
    main()
