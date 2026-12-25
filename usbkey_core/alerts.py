"""Real-time intrusion alerts and anti-tamper notifications for USB-Key v2.

Supports:
- Cross-platform desktop notifications (Windows PowerShell toast, macOS osascript, Linux notify-send)
- Webhook alerts (Discord, Telegram Bot API, or generic JSON webhook)
- Optional webcam intruder snapshot capture (if OpenCV `cv2` is installed)
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import os
import platform
import shutil
import subprocess
import threading
import urllib.request
from typing import Any, Dict, Optional

from .storage import ConfigStore

logger = logging.getLogger("usbkey.alerts")


def send_desktop_notification(title: str, message: str) -> bool:
    """Send a native OS desktop notification."""
    system = platform.system().lower()
    try:
        if system == "linux" and shutil.which("notify-send"):
            res = subprocess.run(["notify-send", "-u", "critical", title, message], timeout=5, check=False)
            return res.returncode == 0
        if system == "darwin" and shutil.which("osascript"):
            safe_t = title.replace('"', '\\"')
            safe_m = message.replace('"', '\\"')
            res = subprocess.run(
                ["osascript", "-e", f'display notification "{safe_m}" with title "{safe_t}"'],
                timeout=5,
                check=False,
            )
            return res.returncode == 0
        if system == "windows":
            shell = shutil.which("powershell") or shutil.which("pwsh")
            if shell:
                safe_t = title.replace("'", "''")
                safe_m = message.replace("'", "''")
                ps = (
                    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
                    "$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
                    "[Windows.UI.Notifications.ToastTemplateType]::ToastText02); "
                    "$nodes = $xml.GetElementsByTagName('text'); "
                    f"$nodes.Item(0).AppendChild($xml.CreateTextNode('{safe_t}')) | Out-Null; "
                    f"$nodes.Item(1).AppendChild($xml.CreateTextNode('{safe_m}')) | Out-Null; "
                    "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); "
                    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('USB-Key').Show($toast)"
                )
                res = subprocess.run([shell, "-NoProfile", "-Command", ps], timeout=8, check=False)
                return res.returncode == 0
    except Exception as exc:
        logger.debug("Desktop notification failed: %s", exc)
    return False


def capture_intruder_snapshot(output_dir: str) -> Optional[str]:
    """Capture a single webcam frame on attack detection if OpenCV (cv2) is installed."""
    try:
        import cv2  # type: ignore
    except ImportError:
        return None
    os.makedirs(output_dir, exist_ok=True)
    cap = cv2.VideoCapture(0)
    try:
        if not cap.isOpened():
            return None
        ok, frame = cap.read()
        if not ok or frame is None:
            return None
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        path = os.path.join(output_dir, f"intruder_{ts}.jpg")
        cv2.imwrite(path, frame)
        return path
    finally:
        cap.release()


def post_webhook(url: str, payload: Dict[str, Any], timeout: float = 8.0) -> bool:
    """POST a JSON payload to a Discord, Telegram, or custom webhook URL."""
    if not url:
        return False
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "USB-Key-v2/2.1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception as exc:
        logger.warning("Webhook alert failed: %s", exc)
        return False


class AlertDispatcher:
    """Dispatches desktop, webhook (Discord/Telegram/custom), and optional webcam alerts."""

    def __init__(self, store: ConfigStore) -> None:
        self.store = store

    def configure(
        self,
        webhook_url: str = "",
        telegram_bot_token: str = "",
        telegram_chat_id: str = "",
        webcam_capture: bool = False,
        desktop_notifications: bool = True,
    ) -> Dict[str, Any]:
        cfg = {
            "webhook_url": webhook_url.strip(),
            "telegram_bot_token": telegram_bot_token.strip(),
            "telegram_chat_id": telegram_chat_id.strip(),
            "webcam_capture": bool(webcam_capture),
            "desktop_notifications": bool(desktop_notifications),
        }
        self.store.data["alerts"] = cfg
        self.store.log_event("ALERTS_CONFIGURED", webhook_set=bool(cfg["webhook_url"]), webcam=cfg["webcam_capture"])
        self.store.save()
        return cfg

    def dispatch_intrusion_alert(
        self,
        title: str,
        detail: str,
        device_id: str = "",
        async_send: bool = True,
    ) -> Optional[str]:
        """Fire configured alerts when an attack or duress event occurs."""
        cfg = self.store.data.get("alerts", {})
        snapshot_path: Optional[str] = None
        if cfg.get("webcam_capture"):
            snap_dir = os.path.join(self.store.config_dir, "intruder_snapshots")
            snapshot_path = capture_intruder_snapshot(snap_dir)

        def _send() -> None:
            if cfg.get("desktop_notifications", True):
                send_desktop_notification(title, detail)

            webhook_url = cfg.get("webhook_url", "")
            if webhook_url:
                text = f"**{title}**\n{detail}\nHost: `{platform.node()}` | Device: `{device_id or 'N/A'}`"
                payload = {"content": text, "text": text, "title": title, "detail": detail, "device_id": device_id}
                post_webhook(webhook_url, payload)

            tg_token = cfg.get("telegram_bot_token", "")
            tg_chat = cfg.get("telegram_chat_id", "")
            if tg_token and tg_chat:
                tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
                post_webhook(tg_url, {"chat_id": tg_chat, "text": f"{title}\n{detail}\nHost: {platform.node()}"})

        if async_send:
            threading.Thread(target=_send, daemon=True).start()
        else:
            _send()
        return snapshot_path
