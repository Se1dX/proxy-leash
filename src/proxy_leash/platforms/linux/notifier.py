"""Linux native desktop notifications (notify-send + kdialog/zenity)."""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import subprocess
from typing import TYPE_CHECKING

from proxy_leash.core.interfaces import Notifier

if TYPE_CHECKING:
    from proxy_leash.platforms.linux.system import LinuxSystemContext

logger = logging.getLogger("proxy_leash.linux.notifier")


class LinuxNotifier(Notifier):
    """Displays KDE/XDG desktop alerts without touching stdout/stderr IPC."""

    def __init__(self, system: LinuxSystemContext) -> None:
        self.system = system

    def _build_gui_env(self) -> dict[str, str]:
        env = dict(os.environ)
        user = self.system.get_target_user_info()
        env.setdefault("DISPLAY", ":0")
        env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{user.uid}")
        env.setdefault(
            "DBUS_SESSION_BUS_ADDRESS",
            f"unix:path=/run/user/{user.uid}/bus",
        )
        return env

    def _spawn_detached(self, cmd: list[str]) -> None:
        env = self._build_gui_env()
        final_cmd = cmd
        if self.system.is_elevated():
            user = self.system.get_target_user_info()
            runuser = shutil.which("runuser")
            if runuser and user.username and user.username != "root":
                final_cmd = [runuser, "-u", user.username, "--", *cmd]

        with contextlib.suppress(OSError):
            subprocess.Popen(
                final_cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )

    def _send_toast(self, urgency: str, title: str, message: str) -> None:
        notify_send = shutil.which("notify-send")
        if notify_send:
            self._spawn_detached([notify_send, "-u", urgency, title, message])

    def notify_error(self, title: str, message: str) -> None:
        """Show both desktop notification and a prominent error dialog."""
        self._send_toast("critical", title, message)
        kdialog = shutil.which("kdialog")
        if kdialog:
            self._spawn_detached([kdialog, "--title", title, "--error", message])
            return
        zenity = shutil.which("zenity")
        if zenity:
            self._spawn_detached([zenity, "--error", "--title", title, "--text", message])

    def notify_warning(self, title: str, message: str) -> None:
        """Display a normal-urgency desktop warning toast."""
        self._send_toast("normal", title, message)

    def notify_info(self, title: str, message: str) -> None:
        """Display a low-urgency informational desktop toast."""
        self._send_toast("low", title, message)
