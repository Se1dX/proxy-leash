"""Linux desktop entry, Dolphin servicemenu, and IPC-safe VS Code wrapper management.

Strictly adheres to KDE Plasma safety constraints: never restarts plasmashell,
never runs kbuildsycoca under sudo, and never modifies kwinrulesrc or panels.
"""

from __future__ import annotations

import logging
import os
import shutil
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from proxy_leash.constants import (
    LINUX_CLAUDE_DESKTOP_FILE,
    LINUX_PROXY_GROUP,
    LINUX_WRAPPER_DIR,
)
from proxy_leash.core.interfaces import LauncherPatcher

if TYPE_CHECKING:
    from proxy_leash.core.models import DiscoveredApp, ShieldConfig
    from proxy_leash.platforms.linux.system import LinuxSystemContext

logger = logging.getLogger("proxy_leash.linux.launchers")

BACKUP_SUFFIX = ".proxy-leash.bak"
DESKTOP_LAUNCHER_SCRIPT = "launch-claude-desktop.sh"
VSCODE_WRAPPER_SCRIPT = "vscode-claude-wrapper.sh"
DOLPHIN_SERVICEMENU_REL = Path(
    ".local/share/kio/servicemenus/com.anthropic.Claude.OpenInCode.desktop"
)


def render_desktop_launcher_script(binary_path: Path, *, group: str = LINUX_PROXY_GROUP) -> str:
    """Render POSIX launcher forwarding KDE/XDG session env cleanly across sg proxyonly."""
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        "export GTK_USE_PORTAL=1\n"
        f"exec sg {group} -c '\n"
        '  export DISPLAY="$1"\n'
        '  export WAYLAND_DISPLAY="$2"\n'
        '  export DBUS_SESSION_BUS_ADDRESS="$3"\n'
        '  export XDG_RUNTIME_DIR="$4"\n'
        '  export XDG_CURRENT_DESKTOP="$5"\n'
        "  export GTK_USE_PORTAL=1\n"
        "  shift 5\n"
        f'  exec "{binary_path.as_posix()}" --internal-launch-desktop "$@"\n'
        "' _ \\\n"
        '  "${DISPLAY:-}" \\\n'
        '  "${WAYLAND_DISPLAY:-}" \\\n'
        '  "${DBUS_SESSION_BUS_ADDRESS:-}" \\\n'
        '  "${XDG_RUNTIME_DIR:-}" \\\n'
        '  "${XDG_CURRENT_DESKTOP:-}" \\\n'
        '  "$@"\n'
    )


def render_vscode_wrapper_script(binary_path: Path, *, group: str = LINUX_PROXY_GROUP) -> str:
    """Render IPC-safe POSIX wrapper for VS Code claudeCode.claudeProcessWrapper.

    Strictly preserves stdin/stdout/stderr for VS Code JSON-RPC IPC and handles
    arbitrary spaces, quotes, and Cyrillic arguments via POSIX positional params.
    """
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        f'if [ -x "{binary_path.as_posix()}" ]; then\n'
        f'  "{binary_path.as_posix()}" --internal-watchdog >/dev/null 2>&1 </dev/null &\n'
        "fi\n"
        f'exec sg {group} -c \'exec "$@"\' _ "$@"\n'
    )


def patch_desktop_file_content(content: str, launcher_path: Path) -> str:
    """Rewrite Exec= lines in a .desktop file to invoke the Proxy Leash launcher."""
    patched_lines: list[str] = []
    for line in content.splitlines():
        if line.startswith("Exec="):
            if "%F" in line:
                placeholder = "%F"
            elif "%f" in line:
                placeholder = "%f"
            elif "%u" in line:
                placeholder = "%u"
            else:
                placeholder = "%U"
            patched_lines.append(f"Exec={launcher_path.as_posix()} {placeholder}")
        elif line.startswith("TryExec="):
            patched_lines.append(f"TryExec={launcher_path.as_posix()}")
        else:
            patched_lines.append(line)
    return "\n".join(patched_lines) + "\n"


def _write_executable_script(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    mode = stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
    os.chmod(path, mode)
    return path


class LinuxLauncherPatcher(LauncherPatcher):
    """Patches .desktop entries, Dolphin servicemenus, and VS Code wrapper on Linux."""

    def __init__(
        self,
        system: LinuxSystemContext,
        *,
        wrapper_dir: Path = LINUX_WRAPPER_DIR,
        desktop_file: Path = LINUX_CLAUDE_DESKTOP_FILE,
    ) -> None:
        self.system = system
        self.wrapper_dir = wrapper_dir
        self.desktop_file = desktop_file

    @property
    def desktop_launcher_path(self) -> Path:
        """Return path to the installed Claude Desktop launcher script."""
        return self.wrapper_dir / DESKTOP_LAUNCHER_SCRIPT

    @property
    def vscode_wrapper_path(self) -> Path:
        """Return path to the installed VS Code Claude Code wrapper script."""
        return self.wrapper_dir / VSCODE_WRAPPER_SCRIPT

    @property
    def dolphin_servicemenu_path(self) -> Path:
        """Return path to the user's KDE Dolphin Claude context menu .desktop file."""
        return self.system.get_target_user_home() / DOLPHIN_SERVICEMENU_REL

    def _backup_once(self, target: Path) -> None:
        backup = target.with_name(f"{target.name}{BACKUP_SUFFIX}")
        if target.is_file() and not backup.exists():
            shutil.copy2(target, backup)

    def _restore_from_backup(self, target: Path, *, chown_user: bool = False) -> None:
        backup = target.with_name(f"{target.name}{BACKUP_SUFFIX}")
        if backup.is_file():
            shutil.copy2(backup, target)
            backup.unlink(missing_ok=True)
            if chown_user:
                self.system.chown_to_target_user(target)

    def _patch_desktop_entry(self, target: Path, *, chown_user: bool = False) -> bool:
        if not target.is_file():
            return False
        original = target.read_text(encoding="utf-8")
        if self.desktop_launcher_path.as_posix() in original:
            return False
        self._backup_once(target)
        updated = patch_desktop_file_content(original, self.desktop_launcher_path)
        target.write_text(updated, encoding="utf-8", newline="\n")
        if chown_user:
            self.system.chown_to_target_user(target)
        return True

    def patch_claude_desktop(self, config: ShieldConfig, app: DiscoveredApp) -> None:
        """Install launcher script and patch system .desktop + Dolphin context menu."""
        _ = (config, app)
        binary_path = self.system.get_binary_install_path()
        _write_executable_script(
            self.desktop_launcher_path,
            render_desktop_launcher_script(binary_path),
        )
        self._patch_desktop_entry(self.desktop_file, chown_user=False)
        self._patch_desktop_entry(self.dolphin_servicemenu_path, chown_user=True)
        logger.info("Patched Linux Claude Desktop launcher entries")

    def restore_claude_desktop(self) -> None:
        """Restore backed-up .desktop and Dolphin entries and remove launcher script."""
        self._restore_from_backup(self.desktop_file, chown_user=False)
        self._restore_from_backup(self.dolphin_servicemenu_path, chown_user=True)
        self.desktop_launcher_path.unlink(missing_ok=True)
        logger.info("Restored Linux Claude Desktop launcher entries")

    def install_vscode_wrapper(self, config: ShieldConfig) -> Path:
        """Install the IPC-safe POSIX wrapper script for VS Code Claude Code."""
        _ = config
        binary_path = self.system.get_binary_install_path()
        path = _write_executable_script(
            self.vscode_wrapper_path,
            render_vscode_wrapper_script(binary_path),
        )
        logger.info("Installed VS Code Claude Code wrapper at %s", path)
        return path

    def remove_vscode_wrapper(self) -> None:
        """Remove the installed VS Code Claude Code wrapper script."""
        self.vscode_wrapper_path.unlink(missing_ok=True)

    def heal_launchers(self, config: ShieldConfig) -> bool:
        """Re-apply .desktop patches if overwritten by a dnf package update."""
        if not config.targets.claude_desktop:
            return False
        changed_sys = self._patch_desktop_entry(self.desktop_file, chown_user=False)
        changed_dolphin = self._patch_desktop_entry(self.dolphin_servicemenu_path, chown_user=True)
        if changed_sys or changed_dolphin:
            logger.info("Self-healed Linux .desktop launcher entries after package change")
            return True
        return False
