"""Windows Desktop & Start Menu shortcuts (.lnk, OneDrive-aware) and VS Code .cmd wrapper."""

from __future__ import annotations

import contextlib
import ctypes
import importlib
import logging
import os
import shutil
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from proxy_leash.core.interfaces import LauncherPatcher

if TYPE_CHECKING:
    from proxy_leash.core.models import DiscoveredApp, ShieldConfig
    from proxy_leash.platforms.windows.discovery import WindowsAppDiscovery
    from proxy_leash.platforms.windows.system import WindowsSystemContext

logger = logging.getLogger("proxy_leash.windows.launchers")

FILE_ATTRIBUTE_HIDDEN = 0x02
BACKUP_SUFFIX = ".proxy-leash.bak"
SHORTCUT_NAME = "Claude.lnk"
START_MENU_SHORTCUT_NAME = "Claude (Protected).lnk"
DUPLICATE_SHORTCUT_NAMES: tuple[str, ...] = (
    "Claude - Shortcut.lnk",
    "Claude (2).lnk",
    "Claude — ярлык.lnk",
    "Claude - ярлык.lnk",
)
VSCODE_WRAPPER_FILENAME = "vscode-claude-wrapper.cmd"


def _set_hidden_attribute(path: Path) -> None:
    if sys.platform != "win32" or not path.exists():
        return
    with contextlib.suppress(OSError):
        ctypes.windll.kernel32.SetFileAttributesW(str(path), FILE_ATTRIBUTE_HIDDEN)


def render_vscode_wrapper_cmd(binary_path: Path) -> str:
    """Render lightweight IPC-safe Windows .cmd shim for claudeCode.claudeProcessWrapper.

    Launches the 24/7 Watchdog detached with redirected stdio so VS Code JSON-RPC
    streams remain completely untouched, then executes %* directly.
    """
    bin_str = str(binary_path)
    return (
        "@echo off\r\n"
        f'if exist "{bin_str}" (\r\n'
        f'  start "" /b "{bin_str}" --internal-watchdog >nul 2>&1 <nul\r\n'
        ")\r\n"
        "%*\r\n"
        "exit /b %ERRORLEVEL%\r\n"
    )


def find_primary_claude_exe(app: DiscoveredApp) -> Path | None:
    """Select the primary claude.exe binary for icon extraction and launching."""
    for exe in app.executables:
        if exe.name.lower() == "claude.exe":
            return exe
    return app.executables[0] if app.executables else None


def create_windows_shortcut(
    shortcut_path: Path,
    target_path: Path,
    *,
    arguments: str = "",
    working_dir: Path | None = None,
    icon_location: str | None = None,
    description: str = "Claude Desktop (Protected by Proxy Leash)",
) -> None:
    """Create or update a native Windows .lnk shortcut via WScript.Shell COM."""
    if sys.platform != "win32":
        return

    shortcut_path.parent.mkdir(parents=True, exist_ok=True)
    win32_client = importlib.import_module("win32com.client")
    shell = win32_client.Dispatch("WScript.Shell")
    shortcut = shell.CreateShortCut(str(shortcut_path))
    shortcut.Targetpath = str(target_path)
    shortcut.Arguments = arguments
    shortcut.WorkingDirectory = str(working_dir if working_dir is not None else target_path.parent)
    shortcut.Description = description
    if icon_location:
        shortcut.IconLocation = icon_location
    shortcut.save()


class WindowsLauncherPatcher(LauncherPatcher):
    """Manages clean OneDrive-aware Claude.lnk, Start Menu shortcut, and VS Code .cmd."""

    def __init__(
        self,
        system: WindowsSystemContext,
        discovery: WindowsAppDiscovery,
        *,
        wrapper_dir: Path | None = None,
        desktop_dir: Path | None = None,
        start_menu_dir: Path | None = None,
    ) -> None:
        self.system = system
        self.discovery = discovery
        program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        self.wrapper_dir = wrapper_dir if wrapper_dir is not None else program_data / "ProxyLeash"
        self._desktop_dir = desktop_dir
        self._start_menu_dir = start_menu_dir

    @property
    def desktop_dir(self) -> Path:
        """Return real Desktop directory (supports OneDrive folder redirection)."""
        if self._desktop_dir is not None:
            return self._desktop_dir
        return self.system.get_desktop_dir()

    @property
    def start_menu_dir(self) -> Path:
        """Return user's Start Menu Programs directory."""
        if self._start_menu_dir is not None:
            return self._start_menu_dir
        app_data = os.environ.get("APPDATA", "").strip()
        base = (
            Path(app_data)
            if app_data
            else self.system.get_target_user_home() / "AppData" / "Roaming"
        )
        return base / "Microsoft" / "Windows" / "Start Menu" / "Programs"

    @property
    def shortcut_path(self) -> Path:
        """Return canonical single Claude.lnk path on the user's Desktop."""
        return self.desktop_dir / SHORTCUT_NAME

    @property
    def start_menu_shortcut_path(self) -> Path:
        """Return protected Start Menu shortcut path."""
        return self.start_menu_dir / START_MENU_SHORTCUT_NAME

    @property
    def vscode_wrapper_path(self) -> Path:
        """Return path to the installed VS Code Claude Code .cmd wrapper."""
        return self.wrapper_dir / VSCODE_WRAPPER_FILENAME

    def _backup_once(self, target: Path) -> None:
        backup = target.with_name(f"{target.name}{BACKUP_SUFFIX}")
        if target.is_file() and not backup.exists():
            shutil.copy2(target, backup)
        _set_hidden_attribute(backup)

    def _remove_duplicate_shortcuts(self) -> None:
        for dup_name in DUPLICATE_SHORTCUT_NAMES:
            dup_path = self.desktop_dir / dup_name
            if dup_path.is_file():
                dup_path.unlink(missing_ok=True)

    def patch_claude_desktop(self, config: ShieldConfig, app: DiscoveredApp) -> None:
        """Create protected Desktop Claude.lnk + Start Menu shortcut with original icon."""
        _ = config
        self._backup_once(self.shortcut_path)
        self._remove_duplicate_shortcuts()

        primary_exe = find_primary_claude_exe(app)
        icon_loc = f"{primary_exe},0" if primary_exe is not None else None
        binary = self.system.get_binary_install_path()

        create_windows_shortcut(
            self.shortcut_path,
            binary,
            arguments="--internal-launch-desktop",
            working_dir=binary.parent,
            icon_location=icon_loc,
        )
        create_windows_shortcut(
            self.start_menu_shortcut_path,
            binary,
            arguments="--internal-launch-desktop",
            working_dir=binary.parent,
            icon_location=icon_loc,
        )
        logger.info(
            "Installed protected Windows shortcuts at %s and Start Menu", self.shortcut_path
        )

    def restore_claude_desktop(self) -> None:
        """Restore original Claude.lnk from backup and remove Start Menu shortcut."""
        backup = self.shortcut_path.with_name(f"{self.shortcut_path.name}{BACKUP_SUFFIX}")
        if backup.is_file():
            shutil.copy2(backup, self.shortcut_path)
            backup.unlink(missing_ok=True)
            logger.info("Restored original Claude.lnk from backup")
        else:
            self.shortcut_path.unlink(missing_ok=True)
        self.start_menu_shortcut_path.unlink(missing_ok=True)

    def install_vscode_wrapper(self, config: ShieldConfig) -> Path:
        """Install the IPC-safe .cmd wrapper shim for VS Code Claude Code."""
        _ = config
        self.wrapper_dir.mkdir(parents=True, exist_ok=True)
        binary = self.system.get_binary_install_path()
        content = render_vscode_wrapper_cmd(binary)
        self.vscode_wrapper_path.write_text(content, encoding="utf-8", newline="")
        logger.info("Installed Windows VS Code wrapper at %s", self.vscode_wrapper_path)
        return self.vscode_wrapper_path

    def remove_vscode_wrapper(self) -> None:
        """Remove the installed VS Code Claude Code .cmd wrapper."""
        self.vscode_wrapper_path.unlink(missing_ok=True)

    def heal_launchers(self, config: ShieldConfig) -> bool:
        """Refresh protected shortcuts (e.g. updated icon path after silent MSIX upgrade)."""
        if not config.targets.claude_desktop:
            return False
        app = self.discovery.find_claude_desktop()
        if not app.installed:
            return False
        self.patch_claude_desktop(config, app)
        return True
