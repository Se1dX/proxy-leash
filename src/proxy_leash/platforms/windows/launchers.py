"""Windows Desktop & Start Menu shortcuts (.lnk, OneDrive-aware) and VS Code .exe wrapper."""

from __future__ import annotations

import contextlib
import ctypes
import importlib
import logging
import os
import shutil
import subprocess
import sys
import tempfile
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
VSCODE_WRAPPER_FILENAME = "vscode-claude-wrapper.exe"
LEGACY_VSCODE_WRAPPER_CMD = "vscode-claude-wrapper.cmd"

CSC_CANDIDATES: tuple[Path, ...] = (
    Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
    Path(r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"),
)

CSHARP_WRAPPER_TEMPLATE = r"""using System;
using System.Diagnostics;
using System.IO;
using System.Text;

internal static class Program
{
    private static string QuoteArg(string arg)
    {
        if (arg.Length == 0) return "\"\"";
        bool needsQuotes = false;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == ' ' || c == '\t' || c == '"' || c == '\n' || c == '\v')
            {
                needsQuotes = true;
                break;
            }
        }
        if (!needsQuotes) return arg;

        StringBuilder sb = new StringBuilder();
        sb.Append('"');
        int backslashes = 0;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }
        if (backslashes > 0) sb.Append('\\', backslashes * 2);
        sb.Append('"');
        return sb.ToString();
    }

    private static int Main(string[] args)
    {
        if (args.Length == 0) return 1;

        string watchdogExe = @"__WATCHDOG_EXE__";
        try
        {
            if (File.Exists(watchdogExe))
            {
                ProcessStartInfo wdInfo = new ProcessStartInfo();
                wdInfo.FileName = watchdogExe;
                wdInfo.Arguments = "--internal-watchdog";
                wdInfo.UseShellExecute = false;
                wdInfo.CreateNoWindow = true;
                wdInfo.RedirectStandardInput = true;
                wdInfo.RedirectStandardOutput = true;
                wdInfo.RedirectStandardError = true;
                Process wd = Process.Start(wdInfo);
                if (wd != null)
                {
                    wd.StandardInput.Close();
                    wd.StandardOutput.Close();
                    wd.StandardError.Close();
                }
            }
        }
        catch
        {
        }

        StringBuilder argBuilder = new StringBuilder();
        for (int i = 1; i < args.Length; i++)
        {
            if (i > 1) argBuilder.Append(' ');
            argBuilder.Append(QuoteArg(args[i]));
        }

        ProcessStartInfo psi = new ProcessStartInfo();
        psi.FileName = args[0];
        psi.Arguments = argBuilder.ToString();
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;

        using (Process child = Process.Start(psi))
        {
            if (child == null) return 1;
            child.WaitForExit();
            return child.ExitCode;
        }
    }
}
"""


def _set_hidden_attribute(path: Path) -> None:
    if sys.platform != "win32" or not path.exists():
        return
    with contextlib.suppress(OSError):
        ctypes.windll.kernel32.SetFileAttributesW(str(path), FILE_ATTRIBUTE_HIDDEN)


def render_vscode_wrapper_cs(watchdog_binary: Path) -> str:
    """Render C# 5 source for the native zero-overhead VS Code IPC wrapper .exe."""
    escaped_path = str(watchdog_binary).replace('"', '""')
    return CSHADOW_REPLACE(CSHARP_WRAPPER_TEMPLATE, escaped_path)


def CSHADOW_REPLACE(template: str, escaped_path: str) -> str:  # noqa: N802
    """Substitute watchdog path into C# wrapper template."""
    return template.replace("__WATCHDOG_EXE__", escaped_path)


def find_csc_compiler() -> Path | None:
    """Locate built-in .NET Framework csc.exe compiler present on Windows 10/11."""
    for candidate in CSC_CANDIDATES:
        if candidate.is_file():
            return candidate
    found = shutil.which("csc")
    return Path(found) if found else None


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
    """Manages clean OneDrive-aware Claude.lnk, Start Menu shortcut, and VS Code .exe."""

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
        """Return path to the installed native VS Code Claude Code .exe wrapper."""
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
        """Compile or install a native .exe wrapper for VS Code (Node rejects .cmd -> EINVAL)."""
        _ = config
        self.wrapper_dir.mkdir(parents=True, exist_ok=True)
        (self.wrapper_dir / LEGACY_VSCODE_WRAPPER_CMD).unlink(missing_ok=True)

        binary = self.system.get_binary_install_path()
        csc = find_csc_compiler() if sys.platform == "win32" else None
        if csc is not None:
            cs_source = render_vscode_wrapper_cs(binary)
            with tempfile.TemporaryDirectory(prefix="pl-wrap-") as tmp_dir:
                cs_file = Path(tmp_dir) / "wrapper.cs"
                out_tmp = Path(tmp_dir) / VSCODE_WRAPPER_FILENAME
                cs_file.write_text(cs_source, encoding="utf-8")
                flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                res = subprocess.run(
                    [
                        str(csc),
                        "/nologo",
                        "/optimize+",
                        "/target:exe",
                        f"/out:{out_tmp}",
                        str(cs_file),
                    ],
                    capture_output=True,
                    check=False,
                    creationflags=flags,
                )
                if res.returncode == 0 and out_tmp.is_file():
                    shutil.copy2(out_tmp, self.vscode_wrapper_path)
                    logger.info("Compiled native VS Code wrapper at %s", self.vscode_wrapper_path)
                    return self.vscode_wrapper_path

        # Fallback: duplicate proxy-leash.exe (argv[0] detection enters IPC wrapper mode)
        if binary.is_file():
            shutil.copy2(binary, self.vscode_wrapper_path)
        else:
            self.vscode_wrapper_path.write_bytes(b"")
        logger.info("Installed fallback VS Code wrapper at %s", self.vscode_wrapper_path)
        return self.vscode_wrapper_path

    def remove_vscode_wrapper(self) -> None:
        """Remove the installed VS Code Claude Code wrapper files."""
        self.vscode_wrapper_path.unlink(missing_ok=True)
        (self.wrapper_dir / LEGACY_VSCODE_WRAPPER_CMD).unlink(missing_ok=True)

    def heal_launchers(self, config: ShieldConfig) -> bool:
        """Refresh protected shortcuts (e.g. updated icon path after silent MSIX upgrade)."""
        if not config.targets.claude_desktop:
            return False
        app = self.discovery.find_claude_desktop()
        if not app.installed:
            return False
        self.patch_claude_desktop(config, app)
        return True
