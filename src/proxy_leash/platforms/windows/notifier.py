"""Windows native topmost desktop alerts via WinAPI MessageBoxW."""

from __future__ import annotations

import contextlib
import ctypes
import sys
import threading

from proxy_leash.core.interfaces import Notifier

MB_OK = 0x00000000
MB_ICONERROR = 0x00000010
MB_ICONWARNING = 0x00000030
MB_ICONINFORMATION = 0x00000040
MB_SETFOREGROUND = 0x00010000
MB_TOPMOST = 0x00040000


class WindowsNotifier(Notifier):
    """Displays non-blocking native Windows alerts over active windows."""

    def _show_async(self, title: str, message: str, flags: int) -> None:
        if sys.platform != "win32":
            return

        def _worker() -> None:
            with contextlib.suppress(OSError):
                ctypes.windll.user32.MessageBoxW(0, message, title, flags)

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()

    def notify_error(self, title: str, message: str) -> None:
        """Display a topmost error alert without blocking the Watchdog loop."""
        self._show_async(title, message, MB_OK | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND)

    def notify_warning(self, title: str, message: str) -> None:
        """Display a topmost warning alert."""
        self._show_async(title, message, MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND)

    def notify_info(self, title: str, message: str) -> None:
        """Display an informational alert."""
        self._show_async(title, message, MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND)
