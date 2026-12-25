"""Modern Desktop GUI Dashboard for USB-Key v2.2 (Windows, Linux, macOS).

Tabs:
1. Devices (up to 10 authorized USB keys + revoked blocklist + 15s Enter-hold enrollment + M-of-N Quorum)
2. Drive Storage & VeraCrypt (odd/even GB visualizer, 256-char password, Windows Hello mount/dismount)
3. Vault & File Locker (built-in Password Manager + drag/select File Encrypt/Decrypt inside USB store_data/)
4. Keys, SSH & Recovery (Facebook/Google/GitHub TOTP + 20s clipboard auto-clear, Ed25519 SSH, backup sync, recovery sheet)
5. Security, Updates & Alerts (live attack log, Duress PIN, Discord/Telegram webhooks, Auto-Updater, Verified VeraCrypt Downloader)

Supports English & Vietnamese (EN/VI) toggle, Dark/Light theme, and --portable Zero-Trace Mode.
"""

from __future__ import annotations

import os
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Dict, Optional
import webbrowser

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
from usbkey_core.i18n import Translator
from usbkey_core.platform_usb import list_usb_devices
from usbkey_core.recovery import RecoveryManager
from usbkey_core.security import SecurityEngine
from usbkey_core.storage import ConfigStore
from usbkey_core.ui import prompt_hold_enter_to_enroll
from usbkey_core.updater import (
    check_app_update,
    download_and_verify,
    fetch_latest_veracrypt_release,
    pick_veracrypt_asset_for_os,
)
from usbkey_core.vault_locker import FileLocker, PasswordVault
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
    def __init__(self, store: Optional[ConfigStore] = None) -> None:
        super().__init__()
        self.store = store or ConfigStore()
        self.tr = Translator(self.store.data.get("language", "en"))
        self.engine = SecurityEngine(self.store)
        self.automount = AutoMountManager(self.store)
        self.recovery = RecoveryManager(self.store)
        self.alerts = AlertDispatcher(self.store)
        self.vault = ExternalKeyVault(self.store)
        self.passkeys = PasskeyManager(self.store)
        self.duress = DuressPinManager(self.store)
        self.theme_name = "dark"

        self.title(f"{self.tr.t('app_title')} v{__version__}")
        self.geometry("980x660")
        self.minsize(860, 580)

        self._build_header()
        self._build_tabs()
        self._apply_theme()
        self._apply_language()
        self.refresh_all()

    def _c(self, key: str) -> str:
        return THEMES[self.theme_name][key]

    def _build_header(self) -> None:
        self.header = tk.Frame(self, height=54)
        self.header.pack(fill="x", padx=14, pady=(10, 6))
        self.title_lbl = tk.Label(self.header, text="", font=("Helvetica", 14, "bold"))
        self.title_lbl.pack(side="left")

        self.status_lbl = tk.Label(self.header, text="", font=("Helvetica", 10))
        self.status_lbl.pack(side="left", padx=14)

        self.theme_btn = tk.Button(self.header, text="", command=self.toggle_theme, relief="flat", padx=10, pady=4)
        self.theme_btn.pack(side="right", padx=4)

        self.lang_btn = tk.Button(self.header, text="", command=self.toggle_language, relief="flat", padx=10, pady=4)
        self.lang_btn.pack(side="right", padx=4)

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(0, 14))

        self.tab_devices = tk.Frame(self.notebook)
        self.tab_storage = tk.Frame(self.notebook)
        self.tab_vault = tk.Frame(self.notebook)
        self.tab_keys = tk.Frame(self.notebook)
        self.tab_security = tk.Frame(self.notebook)
        self.tab_tools = tk.Frame(self.notebook)

        self.notebook.add(self.tab_devices, text=self.tr.t("tab_devices"))
        self.notebook.add(self.tab_storage, text=self.tr.t("tab_storage"))
        self.notebook.add(self.tab_vault, text=self.tr.t("tab_vault"))
        self.notebook.add(self.tab_keys, text=self.tr.t("tab_keys"))
        self.notebook.add(self.tab_security, text=self.tr.t("tab_security"))
        self.notebook.add(self.tab_tools, text="  Advanced Tools  ")

        self._build_devices_tab()
        self._build_storage_tab()
        self._build_vault_tab()
        self._build_keys_tab()
        self._build_security_tab()
        self._build_tools_tab()

    # --- Tab 1: Devices & M-of-N Quorum ---
    def _build_devices_tab(self) -> None:
        cols = ("status", "label", "model", "device_id", "last_seen")
        self.dev_tree = ttk.Treeview(self.tab_devices, columns=cols, show="headings", height=16)
        for col, heading, width in (
            ("status", "Status", 90),
            ("label", "Label", 140),
            ("model", "Model", 170),
            ("device_id", "Device ID", 280),
            ("last_seen", "Last Seen / Reason", 210),
        ):
            self.dev_tree.heading(col, text=heading)
            self.dev_tree.column(col, width=width)
        self.dev_tree.pack(fill="both", expand=True, padx=12, pady=10)

        bar = tk.Frame(self.tab_devices)
        bar.pack(fill="x", padx=12, pady=(0, 12))
        self.btn_refresh = tk.Button(bar, text="", command=self.refresh_devices, padx=10, pady=5)
        self.btn_refresh.pack(side="left", padx=4)
        self.btn_enroll = tk.Button(bar, text="", command=self.enroll_new_usb, bg="#2ea043", fg="white", relief="flat", padx=12, pady=5)
        self.btn_enroll.pack(side="left", padx=4)
        self.btn_remove = tk.Button(bar, text="", command=self.remove_selected_device, bg="#da3633", fg="white", relief="flat", padx=10, pady=5)
        self.btn_remove.pack(side="left", padx=4)
        self.btn_unrevoke = tk.Button(bar, text="", command=self.unrevoke_selected_device, padx=10, pady=5)
        self.btn_unrevoke.pack(side="left", padx=4)
        self.btn_quorum = tk.Button(bar, text="", command=self.set_quorum_gui, bg="#2f81f7", fg="white", relief="flat", padx=10, pady=5)
        self.btn_quorum.pack(side="right", padx=4)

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

    # --- Tab 3: Built-in Password Vault & Encrypted File Locker ---
    def _build_vault_tab(self) -> None:
        top = tk.Frame(self.tab_vault)
        top.pack(fill="x", padx=12, pady=8)
        tk.Label(top, text="USB store_data Folder:").pack(side="left")
        self.vault_dir_var = tk.StringVar(value=os.path.join(self.store.config_dir, "store_data"))
        tk.Entry(top, textvariable=self.vault_dir_var, width=48).pack(side="left", padx=8)
        tk.Button(top, text="Select USB store_data...", command=self._browse_vault_dir).pack(side="left", padx=4)

        self.pw_tree = ttk.Treeview(self.tab_vault, columns=("site", "username", "entry_id"), show="headings", height=11)
        for col, title, w in (("site", "Website / App", 240), ("username", "Username / Email", 260), ("entry_id", "Entry ID", 180)):
            self.pw_tree.heading(col, text=title)
            self.pw_tree.column(col, width=w)
        self.pw_tree.pack(fill="both", expand=True, padx=12, pady=6)

        bar = tk.Frame(self.tab_vault)
        bar.pack(fill="x", padx=12, pady=(4, 12))
        self.btn_add_pw = tk.Button(bar, text="", command=self.add_password_gui, bg="#2f81f7", fg="white", relief="flat", padx=10, pady=5)
        self.btn_add_pw.pack(side="left", padx=4)
        self.btn_copy_pw = tk.Button(bar, text="", command=self.copy_password_gui, bg="#2ea043", fg="white", relief="flat", padx=10, pady=5)
        self.btn_copy_pw.pack(side="left", padx=4)
        self.btn_enc_file = tk.Button(bar, text="", command=self.encrypt_file_gui, bg="#d29922", fg="white", relief="flat", padx=10, pady=5)
        self.btn_enc_file.pack(side="left", padx=4)
        self.btn_dec_file = tk.Button(bar, text="", command=self.decrypt_file_gui, padx=10, pady=5)
        self.btn_dec_file.pack(side="left", padx=4)

    # --- Tab 4: Keys, SSH & Recovery ---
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

    # --- Tab 5: Security, Updates & Alerts ---
    def _build_security_tab(self) -> None:
        controls = tk.Frame(self.tab_security)
        controls.pack(fill="x", padx=12, pady=10)
        tk.Button(controls, text="Set Duress PIN", command=self.set_duress_pin_gui, bg="#da3633", fg="white", relief="flat", padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(controls, text="Configure Webhook / Telegram", command=self.configure_alerts_gui, bg="#2f81f7", fg="white", relief="flat", padx=10, pady=5).pack(side="left", padx=4)
        self.btn_update = tk.Button(controls, text="", command=self.check_updates_gui, bg="#2ea043", fg="white", relief="flat", padx=10, pady=5)
        self.btn_update.pack(side="left", padx=4)
        self.btn_vc_dl = tk.Button(controls, text="", command=self.download_veracrypt_gui, padx=10, pady=5)
        self.btn_vc_dl.pack(side="left", padx=4)
        tk.Button(controls, text="Refresh Log", command=self.refresh_log, padx=10, pady=5).pack(side="right", padx=4)

        self.log_text = tk.Text(self.tab_security, height=20, font=("Courier", 9), state="disabled")
        self.log_text.pack(fill="both", expand=True, padx=12, pady=(0, 12))

    # --- Tab 6: Advanced Tools (v2.3 - v2.6) ---
    def _build_tools_tab(self) -> None:
        grid = tk.Frame(self.tab_tools)
        grid.pack(fill="both", expand=True, padx=16, pady=16)

        tools = [
            ("10 Host PCs — View Current PC ID", self._tool_host_id, "#2f81f7"),
            ("Shamir Secret Sharing (Split 3-of-5)", self._tool_shamir_split, "#2ea043"),
            ("PNG Steganography — Hide Key in Image", self._tool_stego_hide, "#2f81f7"),
            ("Crypto Wallet Seed Vault — Add Seed", self._tool_add_seed, "#d29922"),
            ("USB Drive Health & Bad-Block Check", self._tool_drive_health, "#2ea043"),
            ("Password Strength & Reuse Auditor", self._tool_audit_passwords, "#2f81f7"),
            ("Hardware File Signer — Sign File", self._tool_sign_file, "#2ea043"),
            ("Decoy PIN (Plausible Deniability)", self._tool_set_decoy_pin, "#da3633"),
            ("Schedule Auto-Backup & Key Rotation", self._tool_schedule_backup, "#2f81f7"),
            ("Offline Encrypted QR Transfer (.html)", self._tool_export_qr, "#d29922"),
        ]
        for idx, (label, cmd, color) in enumerate(tools):
            r, c = divmod(idx, 2)
            tk.Button(
                grid,
                text=label,
                command=cmd,
                bg=color,
                fg="white",
                relief="flat",
                font=("Helvetica", 10, "bold"),
                padx=14,
                pady=12,
                width=38,
            ).grid(row=r, column=c, padx=10, pady=8, sticky="ew")
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

    def _tool_host_id(self) -> None:
        from usbkey_core.host_devices import get_current_host_identity
        h = get_current_host_identity()
        messagebox.showinfo("Current Host PC Identity", f"Host ID: {h.host_id}\nHostname: {h.hostname}\nModel: {h.model}\nOS: {h.os_name}")

    def _tool_shamir_split(self) -> None:
        from usbkey_core.shamir import split_secret
        secret = simpledialog.askstring("Shamir SSS", "Enter secret or recovery code to split (3-of-5):", show="*", parent=self)
        if not secret:
            return
        shares = split_secret(secret.encode("utf-8"), threshold=3, total_shares=5)
        messagebox.showinfo("Shamir 3-of-5 Shares", "Store each share separately (any 3 reconstruct):\n\n" + "\n".join(shares))

    def _tool_stego_hide(self) -> None:
        from usbkey_core.stego import create_minimal_png, embed_key_in_png
        out = filedialog.asksaveasfilename(defaultextension=".png", initialfile="photo_key.png", title="Save Stego PNG Keyfile")
        if not out:
            return
        cover = out + ".cover.tmp"
        with open(cover, "wb") as fh:
            fh.write(create_minimal_png(64, 64))
        try:
            embed_key_in_png(cover, out, self.store.master_secret, f"USBKEY-STEGO|{self.store.device_count()}")
            messagebox.showinfo("Steganography Ready", f"Hidden encrypted keyfile embedded in valid PNG:\n{out}")
        finally:
            if os.path.exists(cover):
                os.remove(cover)

    def _tool_add_seed(self) -> None:
        from usbkey_core.seed_notes import SeedAndNotesVault
        wallet = simpledialog.askstring("Wallet Name", "Crypto wallet label (e.g. Ledger Main):", parent=self)
        if not wallet:
            return
        phrase = simpledialog.askstring("Seed Phrase", "Enter 12 or 24-word recovery phrase:", show="*", parent=self)
        if not phrase:
            return
        try:
            sn = SeedAndNotesVault(self.vault_dir_var.get().strip(), self.store.master_secret)
            rec = sn.add_seed_phrase(wallet, phrase)
            messagebox.showinfo("Seed Saved", f"Encrypted seed saved.\nMasked preview: {rec['masked_preview']}")
        except ValueError as exc:
            messagebox.showerror("Invalid Seed", str(exc))

    def _tool_drive_health(self) -> None:
        from usbkey_core.drive_health import inspect_drive_health
        d = filedialog.askdirectory(title="Select USB Drive to Inspect")
        if not d:
            return
        rep = inspect_drive_health(d)
        warns = "\n".join(rep.warnings) if rep.warnings else "None"
        messagebox.showinfo("USB Drive Health", f"Status: {rep.status}\nTotal: {rep.total_gb} GB | Free: {rep.free_gb} GB\nWrite/Read SHA-256 Verified: {rep.write_read_verified}\nWarnings: {warns}")

    def _tool_audit_passwords(self) -> None:
        from usbkey_core.password_audit import audit_password_vault
        rep = audit_password_vault(self._pw_vault())
        details = "\n".join(rep.findings) if rep.findings else "No issues found!"
        messagebox.showinfo("Password Vault Audit", f"Security Score: {rep.score}/100 ({rep.total_entries} entries)\n\n{details}")

    def _tool_sign_file(self) -> None:
        from usbkey_core.file_signer import sign_file
        path = filedialog.askopenfilename(title="Select File to Sign")
        if not path:
            return
        sig_path, rec = sign_file(path, self.store.master_secret, "USB-KEY-DASHBOARD")
        messagebox.showinfo("File Signed", f"Signature saved:\n{sig_path}\nSHA-256: {rec['sha256'][:24]}...")

    def _tool_set_decoy_pin(self) -> None:
        from usbkey_core.decoy_vault import DecoyVaultManager
        pin = simpledialog.askstring("Decoy PIN", "Enter 6+ char Decoy PIN (opens believable fake vault):", show="*", parent=self)
        if not pin:
            return
        DecoyVaultManager(self.store, self.vault_dir_var.get().strip()).configure_decoy_pin(pin)
        self.refresh_log()
        messagebox.showinfo("Decoy Vault Ready", "Decoy PIN configured with realistic dummy vault entries.")

    def _tool_schedule_backup(self) -> None:
        from usbkey_core.scheduler import BackupAndRotationScheduler
        hrs = simpledialog.askinteger("Auto-Backup Interval", "Backup interval in hours (e.g. 24 = daily, 168 = weekly):", initialvalue=24, minvalue=1, parent=self)
        if not hrs:
            return
        days = simpledialog.askinteger("Key Rotation Reminder", "Remind to rotate 256-char keys every X days:", initialvalue=90, minvalue=7, parent=self)
        if not days:
            return
        BackupAndRotationScheduler(self.store).configure(backup_interval_hours=hrs, key_rotation_days=days)
        self.refresh_log()
        messagebox.showinfo("Scheduler Saved", f"Auto-backup every {hrs}h; key rotation reminder every {days} days.")

    def _tool_export_qr(self) -> None:
        from usbkey_core.qr_transfer import export_offline_qr_html
        secret = simpledialog.askstring("Offline QR Transfer", "Enter TOTP URI, Shamir share, or short secret:", show="*", parent=self)
        if not secret:
            return
        out = filedialog.asksaveasfilename(defaultextension=".html", initialfile="USBKey_QR_Transfer.html", title="Save Offline QR HTML")
        if not out:
            return
        export_offline_qr_html("USB-Key Offline QR Transfer", secret, out, encrypt_with_master=self.store.master_secret)
        messagebox.showinfo("QR Exported", f"Air-gapped encrypted QR page saved to:\n{out}")

    # --- Theme & Language ---
    def _apply_theme(self) -> None:
        bg, fg = self._c("bg"), self._c("fg")
        self.configure(bg=bg)
        self.header.configure(bg=bg)
        self.title_lbl.configure(bg=bg, fg=fg)
        self.status_lbl.configure(bg=bg, fg=self._c("muted"))
        for tab in (self.tab_devices, self.tab_storage, self.tab_vault, self.tab_keys, self.tab_security, self.tab_tools):
            tab.configure(bg=bg)
        self.storage_canvas.configure(bg=self._c("panel"))
        self.storage_summary.configure(bg=bg, fg=fg)
        self.log_text.configure(bg=self._c("panel"), fg=fg)

    def _apply_language(self) -> None:
        self.title(f"{self.tr.t('app_title')} v{__version__}")
        self.title_lbl.config(text=f"{self.tr.t('app_title')} v{__version__}")
        self.theme_btn.config(text=self.tr.t("toggle_theme"))
        self.lang_btn.config(text=self.tr.t("toggle_lang"))
        self.notebook.tab(0, text=self.tr.t("tab_devices"))
        self.notebook.tab(1, text=self.tr.t("tab_storage"))
        self.notebook.tab(2, text=self.tr.t("tab_vault"))
        self.notebook.tab(3, text=self.tr.t("tab_keys"))
        self.notebook.tab(4, text=self.tr.t("tab_security"))
        self.btn_refresh.config(text=self.tr.t("btn_refresh"))
        self.btn_enroll.config(text=self.tr.t("btn_enroll"))
        self.btn_remove.config(text=self.tr.t("btn_remove"))
        self.btn_unrevoke.config(text=self.tr.t("btn_unrevoke"))
        self.btn_quorum.config(text=self.tr.t("btn_set_quorum"))
        self.btn_add_pw.config(text=self.tr.t("btn_add_pw"))
        self.btn_copy_pw.config(text=self.tr.t("btn_copy_pw"))
        self.btn_enc_file.config(text=self.tr.t("btn_encrypt_file"))
        self.btn_dec_file.config(text=self.tr.t("btn_decrypt_file"))
        self.btn_update.config(text=self.tr.t("btn_check_update"))
        self.btn_vc_dl.config(text=self.tr.t("btn_get_veracrypt"))

    def toggle_theme(self) -> None:
        self.theme_name = "light" if self.theme_name == "dark" else "dark"
        self._apply_theme()

    def toggle_language(self) -> None:
        new_lang = self.tr.toggle()
        self.store.data["language"] = new_lang
        self.store.save()
        self._apply_language()
        self.refresh_all()

    def refresh_all(self) -> None:
        mode = self.tr.t("portable_on") if self.store.portable_mode else self.tr.t("portable_off")
        self.status_lbl.config(
            text=f"{mode} | Keys: {self.store.device_count()}/{MAX_DEVICES} | Quorum: {self.store.quorum_required}-of-N"
        )
        self.refresh_devices()
        self.refresh_passwords()
        self.refresh_keys()
        self.refresh_log()

    # --- Device & Quorum Actions ---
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

    def set_quorum_gui(self) -> None:
        val = simpledialog.askinteger(
            "M-of-N Quorum",
            f"How many authorized USB keys must be plugged in simultaneously? (1–{MAX_DEVICES}, e.g. 2 for Two-Key mode):",
            initialvalue=self.store.quorum_required,
            minvalue=1,
            maxvalue=MAX_DEVICES,
            parent=self,
        )
        if val is not None:
            self.store.set_quorum_required(val)
            self.refresh_all()
            messagebox.showinfo("Quorum Updated", f"High-Security Quorum set to {val}-of-N keys.")

    # --- Storage & VeraCrypt Actions ---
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
        self.vault_dir_var.set(paths["store_data"])
        self.preview_storage_layout()
        self.refresh_all()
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

    # --- Vault & File Locker Actions ---
    def _browse_vault_dir(self) -> None:
        d = filedialog.askdirectory(title="Select USB store_data Folder")
        if d:
            self.vault_dir_var.set(d)
            self.refresh_passwords()

    def _pw_vault(self) -> PasswordVault:
        return PasswordVault(self.vault_dir_var.get().strip(), self.store.master_secret)

    def refresh_passwords(self) -> None:
        for item in self.pw_tree.get_children():
            self.pw_tree.delete(item)
        try:
            for rec in self._pw_vault().list_entries():
                self.pw_tree.insert("", "end", values=(rec["site"], rec["username"], rec["entry_id"]))
        except Exception:
            pass

    def add_password_gui(self) -> None:
        site = simpledialog.askstring("Site", "Website or App name:", parent=self)
        if not site:
            return
        user = simpledialog.askstring("Username", "Username / Email:", parent=self) or ""
        pw = simpledialog.askstring("Password", "Password:", show="*", parent=self)
        if not pw:
            return
        self._pw_vault().add_entry(site, user, pw)
        self.refresh_passwords()

    def copy_password_gui(self) -> None:
        sel = self.pw_tree.selection()
        if not sel:
            return
        entry_id = self.pw_tree.item(sel[0])["values"][2]
        entry = self._pw_vault().get_entry(entry_id)
        if not entry:
            messagebox.showerror("Error", "Could not decrypt password entry.")
            return
        copy_with_auto_clear(entry["password"], clear_after_seconds=20.0, tk_root=self)
        messagebox.showinfo("Copied", f"Password for {entry['site']} copied! Clipboard will auto-clear in 20s.")

    def encrypt_file_gui(self) -> None:
        src = filedialog.askopenfilename(title="Select File to Encrypt into USB Locker")
        if not src:
            return
        locker = FileLocker(self.vault_dir_var.get().strip(), self.store.master_secret)
        out = locker.encrypt_file(src)
        messagebox.showinfo("Encrypted", f"Encrypted file saved strictly inside USB locker:\n{out}")

    def decrypt_file_gui(self) -> None:
        enc = filedialog.askopenfilename(title="Select .usbkey_enc File to Decrypt", filetypes=[("USB-Key Encrypted", "*.usbkey_enc"), ("All", "*.*")])
        if not enc:
            return
        default_name = os.path.basename(enc).removesuffix(".usbkey_enc")
        out = filedialog.asksaveasfilename(title="Save Decrypted File As", initialfile=default_name)
        if not out:
            return
        locker = FileLocker(self.vault_dir_var.get().strip(), self.store.master_secret)
        try:
            locker.decrypt_file(enc, out)
            messagebox.showinfo("Decrypted", f"Decrypted and verified integrity:\n{out}")
        except Exception as exc:
            messagebox.showerror("Decryption Failed", str(exc))

    # --- Keys, SSH & Recovery ---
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

    # --- Security, Updates & Alerts ---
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

    def check_updates_gui(self) -> None:
        try:
            info = check_app_update()
            if info.update_available:
                if messagebox.askyesno("Update Available", f"New version {info.tag_name} is available (current: v{__version__}). Open release page?"):
                    webbrowser.open(info.html_url)
            else:
                messagebox.showinfo("Up to Date", f"USB-Key v{__version__} is up to date (latest: {info.tag_name}).")
        except Exception as exc:
            messagebox.showerror("Update Check Failed", str(exc))

    def download_veracrypt_gui(self) -> None:
        try:
            rel = fetch_latest_veracrypt_release()
            asset = pick_veracrypt_asset_for_os(rel.assets)
            if not asset:
                webbrowser.open(rel.html_url)
                return
            dest = filedialog.asksaveasfilename(title="Save Official VeraCrypt Installer", initialfile=asset["name"])
            if not dest:
                return
            path, sha256 = download_and_verify(asset["browser_download_url"], dest)
            messagebox.showinfo("VeraCrypt Downloaded", f"Saved to:\n{path}\n\nSHA-256:\n{sha256}")
        except Exception as exc:
            messagebox.showerror("VeraCrypt Download Failed", str(exc))

    def refresh_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", tk.END)
        for entry in reversed(self.store.data.get("security_log", [])[-50:]):
            self.log_text.insert(tk.END, f"{entry.get('timestamp')} | {entry.get('event')} | {entry}\n")
        self.log_text.configure(state="disabled")


def main() -> None:
    if "--portable" in sys.argv:
        os.environ["USBKEY_PORTABLE"] = "1"
    app = USBKeyDashboard()
    app.mainloop()


if __name__ == "__main__":
    main()
