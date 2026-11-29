"""Single entrypoint for Proxy Leash."""

from __future__ import annotations

import contextlib
import ctypes
import os
import subprocess
import sys
from pathlib import Path

from proxy_leash.ui.cli import run_cli

ATTACH_PARENT_PROCESS = -1
CLI_OUTPUT_FLAGS = frozenset(
    {
        "-h",
        "--help",
        "--version",
        "--status",
        "--doctor",
        "--install",
        "--update",
        "--toggle",
        "--uninstall",
        "--tui",
    }
)


def _run_ipc_wrapper_fallback(target_args: list[str]) -> int:
    """IPC-safe wrapper fallback when invoked as vscode-claude-wrapper.exe."""
    if not target_args:
        return 1
    if getattr(sys, "frozen", False):
        flags = (
            getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if sys.platform == "win32"
            else 0
        )
        with contextlib.suppress(OSError):
            subprocess.Popen(
                [sys.executable, "--internal-watchdog"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
                close_fds=True,
            )
    proc = subprocess.run(target_args, check=False)
    return proc.returncode


def _prepare_windows_console_streams(argv: list[str]) -> None:
    """Handle stdio safely for windowed (console=False) Windows PyInstaller binaries."""
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        return

    wants_console = any(arg in CLI_OUTPUT_FLAGS for arg in argv)
    if wants_console and sys.stdout is None:
        with contextlib.suppress(OSError):
            if ctypes.windll.kernel32.AttachConsole(ATTACH_PARENT_PROCESS):
                sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")  # noqa: SIM115
                sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace")  # noqa: SIM115

    # Prevent NoneType.write crashes under windowed PyInstaller builds
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115


def main(argv: list[str] | None = None) -> int:
    """Run the Proxy Leash single-binary entrypoint."""
    args = argv if argv is not None else sys.argv[1:]
    if sys.argv and Path(sys.argv[0]).name.lower() == "vscode-claude-wrapper.exe":
        return _run_ipc_wrapper_fallback(args)
    _prepare_windows_console_streams(args)
    return run_cli(args)


if __name__ == "__main__":
    raise SystemExit(main())
