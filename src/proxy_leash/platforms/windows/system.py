"""Windows system context: UAC check, OneDrive-aware Desktop, WinAPI Mutex."""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import logging
import os
import shutil
import sys
from pathlib import Path

from proxy_leash.constants import WINDOWS_INSTALL_DIR, WINDOWS_MUTEX_NAME
from proxy_leash.core.interfaces import SystemContext

logger = logging.getLogger("proxy_leash.windows.system")

CSIDL_DESKTOPDIRECTORY = 0x0010
ERROR_ALREADY_EXISTS = 183
MAX_PATH_BUF = 4096


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _files_identical(left: Path, right: Path) -> bool:
    try:
        if left.stat().st_size != right.stat().st_size:
            return False
        return _sha256_file(left) == _sha256_file(right)
    except OSError:
        return False


class WindowsSystemContext(SystemContext):
    """OS-level helpers for Windows 10/11."""

    def __init__(
        self,
        *,
        install_dir: Path = WINDOWS_INSTALL_DIR,
    ) -> None:
        self._install_dir = install_dir
        self._mutex_handle: int | None = None

    def is_elevated(self) -> bool:
        """Return True if the process holds Windows Administrator privileges."""
        if sys.platform != "win32":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:
            return False

    def get_target_user_home(self) -> Path:
        """Return the current interactive user's profile directory."""
        user_profile = os.environ.get("USERPROFILE", "").strip()
        if user_profile:
            return Path(user_profile)
        return Path.home()

    def get_desktop_dir(self) -> Path:
        """Resolve real Desktop folder via WinAPI SHGetFolderPathW (OneDrive-aware)."""
        if sys.platform == "win32":
            buf = ctypes.create_unicode_buffer(MAX_PATH_BUF)
            result = ctypes.windll.shell32.SHGetFolderPathW(
                0,
                CSIDL_DESKTOPDIRECTORY,
                0,
                0,
                buf,
            )
            if result == 0 and buf.value:
                return Path(buf.value)
        return self.get_target_user_home() / "Desktop"

    def get_binary_install_path(self) -> Path:
        """Return canonical install path C:\\Program Files\\ProxyLeash\\proxy-leash.exe."""
        return self._install_dir / "proxy-leash.exe"

    def ensure_self_installed(self) -> Path:
        """Install the frozen .exe into Program Files\\ProxyLeash safely even if locked."""
        target = self.get_binary_install_path()
        is_frozen = bool(getattr(sys, "frozen", False))
        if not is_frozen:
            return target if target.exists() else Path(sys.executable)

        current = Path(sys.executable).resolve()
        old_backup = target.with_name(f"{target.name}.old")
        with contextlib.suppress(OSError):
            old_backup.unlink(missing_ok=True)

        if target.exists() and (current == target.resolve() or _files_identical(current, target)):
            return target

        if not self.is_elevated():
            logger.warning("Skipping self-install to %s: Administrator rights required", target)
            return current

        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_name(f".{target.name}.tmp")
        try:
            shutil.copy2(current, tmp_path)
            try:
                os.replace(tmp_path, target)
            except PermissionError:
                # Windows permits renaming a running .exe even when overwriting is denied
                with contextlib.suppress(OSError):
                    old_backup.unlink(missing_ok=True)
                os.replace(target, old_backup)
                os.replace(tmp_path, target)
            logger.info("Installed binary to %s", target)
        except OSError:
            tmp_path.unlink(missing_ok=True)
            raise
        return target

    def acquire_single_instance_lock(self, lock_name: str) -> bool:
        """Acquire a kernel-level WinAPI named Mutex for single-instance enforcement."""
        if sys.platform != "win32":
            return True

        mutex_name = (
            WINDOWS_MUTEX_NAME if lock_name == "proxy-leash-watchdog" else f"Local\\{lock_name}"
        )
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = int(kernel32.CreateMutexW(None, False, mutex_name))
        if handle == 0:
            return False

        last_err = ctypes.get_last_error()
        if last_err == ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(handle)
            return False

        self._mutex_handle = handle
        return True

    def release_single_instance_lock(self) -> None:
        """Release and close the held WinAPI Mutex."""
        if self._mutex_handle is None:
            return
        if sys.platform == "win32":
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            with contextlib.suppress(OSError):
                kernel32.ReleaseMutex(self._mutex_handle)
            with contextlib.suppress(OSError):
                kernel32.CloseHandle(self._mutex_handle)
        self._mutex_handle = None
