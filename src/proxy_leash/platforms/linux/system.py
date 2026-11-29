"""Linux system context: SUDO_USER resolution, /usr/bin self-install, fcntl lock."""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from proxy_leash.constants import LINUX_BINARY_PATH
from proxy_leash.core.interfaces import SystemContext

logger = logging.getLogger("proxy_leash.linux.system")


@dataclass(frozen=True, slots=True)
class LinuxUserInfo:
    """Resolved interactive Linux user account behind sudo."""

    username: str
    uid: int
    gid: int
    home: Path


class LinuxSystemContext(SystemContext):
    """OS-level helpers tailored for RED OS 8 / RHEL-compatible Linux systems."""

    def __init__(self, *, binary_install_path: Path = LINUX_BINARY_PATH) -> None:
        self._binary_install_path = binary_install_path
        self._lock_file: IO[str] | None = None

    def is_elevated(self) -> bool:
        """Return True if running with effective UID 0."""
        if sys.platform != "win32":
            return os.geteuid() == 0
        return False

    def get_target_user_info(self) -> LinuxUserInfo:
        """Resolve the real user account even when invoked via sudo."""
        if sys.platform != "win32":
            import pwd

            sudo_user = os.environ.get("SUDO_USER", "").strip()
            if sudo_user and sudo_user != "root":
                with contextlib.suppress(KeyError):
                    pw = pwd.getpwnam(sudo_user)
                    return LinuxUserInfo(
                        username=pw.pw_name,
                        uid=pw.pw_uid,
                        gid=pw.pw_gid,
                        home=Path(pw.pw_dir),
                    )

            pw = pwd.getpwuid(os.getuid())
            return LinuxUserInfo(
                username=pw.pw_name,
                uid=pw.pw_uid,
                gid=pw.pw_gid,
                home=Path(pw.pw_dir),
            )

        return LinuxUserInfo(
            username=os.environ.get("USER", "user"),
            uid=1000,
            gid=1000,
            home=Path.home(),
        )

    def get_target_user_home(self) -> Path:
        """Return the real interactive user's home directory."""
        return self.get_target_user_info().home

    def chown_to_target_user(self, path: Path) -> None:
        """Ensure user-owned files created under sudo belong to SUDO_USER."""
        if sys.platform != "win32" and self.is_elevated():
            user = self.get_target_user_info()
            if user.uid != 0:
                with contextlib.suppress(OSError):
                    os.chown(path, user.uid, user.gid)

    def get_binary_install_path(self) -> Path:
        """Return /usr/bin/proxy-leash (RED OS 8 sudo ignores /usr/local/bin)."""
        return self._binary_install_path

    def ensure_self_installed(self) -> Path:
        """Install the frozen single binary into /usr/bin/proxy-leash without home symlinks."""
        target = self._binary_install_path
        is_frozen = bool(getattr(sys, "frozen", False))
        if not is_frozen:
            return target if target.exists() else Path(sys.executable)

        current = Path(sys.executable).resolve()
        if target.exists() and current == target.resolve():
            return target

        if not self.is_elevated():
            logger.warning("Skipping self-install to %s: root privileges required", target)
            return current

        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_name(f".{target.name}.tmp")
        try:
            shutil.copy2(current, tmp_path)
            # System CLI in /usr/bin must be root-writable and world-executable (0755)
            mode = stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
            os.chmod(tmp_path, mode)
            os.replace(tmp_path, target)
            logger.info("Installed binary to %s", target)
        except OSError:
            tmp_path.unlink(missing_ok=True)
            raise
        return target

    def acquire_single_instance_lock(self, lock_name: str) -> bool:
        """Acquire a non-blocking fcntl flock for single-instance enforcement."""
        if sys.platform == "win32":
            return True

        import fcntl

        uid = self.get_target_user_info().uid
        lock_path = Path(tempfile.gettempdir()) / f"{lock_name}-{uid}.lock"
        handle: IO[str] | None = None
        try:
            handle = lock_path.open("w", encoding="utf-8")
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            handle.write(f"{os.getpid()}\n")
            handle.flush()
        except OSError:
            if handle is not None:
                with contextlib.suppress(OSError):
                    handle.close()
            return False

        self._lock_file = handle
        return True

    def release_single_instance_lock(self) -> None:
        """Release the held fcntl lock cleanly."""
        if self._lock_file is None:
            return
        if sys.platform != "win32":
            import fcntl

            with contextlib.suppress(OSError):
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            self._lock_file.close()
        self._lock_file = None
