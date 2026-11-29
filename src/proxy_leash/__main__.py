"""Single entrypoint for Proxy Leash."""

from __future__ import annotations

import contextlib
import ctypes
import os
import sys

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
    _prepare_windows_console_streams(args)
    return run_cli(args)


if __name__ == "__main__":
    raise SystemExit(main())
