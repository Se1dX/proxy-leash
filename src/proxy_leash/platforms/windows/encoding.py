"""Safe decoding for localized Windows console tools (netsh, schtasks, winget)."""

from __future__ import annotations

import subprocess
import sys


def decode_windows_console_bytes(raw: bytes | None, *, prefer_utf8: bool = False) -> str:
    """Decode raw bytes from Windows CLI utilities without raising UnicodeDecodeError.

    Classic Windows tools (netsh, schtasks) emit OEM codepages (e.g. cp866 on
    Russian Windows, containing bytes like 0x98 invalid in cp1251), whereas modern
    tools like winget emit UTF-8.
    """
    if not raw:
        return ""
    if prefer_utf8:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            pass
    encoding = "oem" if sys.platform == "win32" else "utf-8"
    return raw.decode(encoding, errors="replace")


def run_windows_cmd(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    prefer_utf8: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Execute a Windows CLI command with CREATE_NO_WINDOW and safe OEM/UTF-8 decoding."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    raw = subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        check=False,
        creationflags=flags,
    )
    return subprocess.CompletedProcess(
        args=raw.args,
        returncode=raw.returncode,
        stdout=decode_windows_console_bytes(raw.stdout, prefer_utf8=prefer_utf8),
        stderr=decode_windows_console_bytes(raw.stderr, prefer_utf8=prefer_utf8),
    )
