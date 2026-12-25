"""Multi-language UI translation module (English & Vietnamese) for USB-Key v2.2."""

from __future__ import annotations

from typing import Dict

SUPPORTED_LANGUAGES = ("en", "vi")

TRANSLATIONS: Dict[str, Dict[str, str]] = {
    "en": {
        "app_title": "USB-Key Security Dashboard",
        "toggle_theme": "Toggle Light/Dark",
        "toggle_lang": "Tiếng Việt (VI)",
        "tab_devices": "  Devices (10)  ",
        "tab_storage": "  Drive Storage & VeraCrypt  ",
        "tab_vault": "  Vault & File Locker  ",
        "tab_keys": "  Keys, SSH & Recovery  ",
        "tab_security": "  Security & Alerts  ",
        "btn_refresh": "Refresh",
        "btn_enroll": "Enroll New USB (15s Enter Hold)",
        "btn_remove": "Remove Selected",
        "btn_unrevoke": "Unrevoke Selected",
        "btn_check_update": "Check for Updates",
        "btn_get_veracrypt": "Get Latest VeraCrypt",
        "btn_set_quorum": "Set M-of-N Quorum",
        "btn_add_pw": "Add Password",
        "btn_copy_pw": "Copy Password (20s Clear)",
        "btn_encrypt_file": "Encrypt File to USB Locker",
        "btn_decrypt_file": "Decrypt File from USB Locker",
        "portable_on": "PORTABLE ZERO-TRACE MODE",
        "portable_off": "Standard Local Mode",
    },
    "vi": {
        "app_title": "Bảng Điều Khiển Bảo Mật USB-Key",
        "toggle_theme": "Đổi Sáng/Tối",
        "toggle_lang": "English (EN)",
        "tab_devices": "  Thiết Bị (10)  ",
        "tab_storage": "  Ổ Đĩa & VeraCrypt  ",
        "tab_vault": "  Mật Khẩu & Khóa Tệp  ",
        "tab_keys": "  Khóa, SSH & Khôi Phục  ",
        "tab_security": "  Bảo Mật & Cảnh Báo  ",
        "btn_refresh": "Làm Mới",
        "btn_enroll": "Thêm USB Mới (Giữ Enter 15s)",
        "btn_remove": "Xóa Thiết Bị",
        "btn_unrevoke": "Mở Khóa Thiết Bị Bị Chặn",
        "btn_check_update": "Kiểm Tra Cập Nhật",
        "btn_get_veracrypt": "Tải VeraCrypt Mới Nhất",
        "btn_set_quorum": "Cài Đặt M-of-N Quorum",
        "btn_add_pw": "Thêm Mật Khẩu",
        "btn_copy_pw": "Sao Chép Mật Khẩu (Xóa sau 20s)",
        "btn_encrypt_file": "Mã Hóa Tệp Vào USB",
        "btn_decrypt_file": "Giải Mã Tệp Từ USB",
        "portable_on": "CHẾ ĐỘ DI ĐỘNG (KHÔNG LƯU TRÊN MÁY)",
        "portable_off": "Chế Độ Tiêu Chuẩn",
    },
}


class Translator:
    """Simple EN/VI translator with fallback to English."""

    def __init__(self, lang: str = "en") -> None:
        self.lang = lang if lang in SUPPORTED_LANGUAGES else "en"

    def set_language(self, lang: str) -> None:
        if lang in SUPPORTED_LANGUAGES:
            self.lang = lang

    def toggle(self) -> str:
        self.lang = "vi" if self.lang == "en" else "en"
        return self.lang

    def t(self, key: str) -> str:
        return TRANSLATIONS.get(self.lang, TRANSLATIONS["en"]).get(key, TRANSLATIONS["en"].get(key, key))
