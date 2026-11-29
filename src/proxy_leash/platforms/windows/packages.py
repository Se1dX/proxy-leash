"""Windows package manager (winget) with forced proxy routing."""

from __future__ import annotations

import logging
import os
import shutil
from typing import TYPE_CHECKING

from proxy_leash.constants import WINDOWS_CLAUDE_WINGET_ID, WINDOWS_VSCODE_WINGET_ID
from proxy_leash.core.interfaces import PackageManager
from proxy_leash.core.models import CheckResult
from proxy_leash.platforms.windows.encoding import run_windows_cmd

if TYPE_CHECKING:
    import subprocess
    from collections.abc import Callable

    from proxy_leash.core.models import ProxyConfig
    from proxy_leash.platforms.windows.discovery import WindowsAppDiscovery

    CommandRunner = Callable[[list[str], dict[str, str] | None], subprocess.CompletedProcess[str]]

logger = logging.getLogger("proxy_leash.windows.packages")

# winget exit codes indicating package is already installed / no applicable update found
# (signed int32 and unsigned uint32 forms of 0x8A15002B and 0x8A150014)
WINGET_OK_CODES: frozenset[int] = frozenset(
    {
        0,
        -1978335189,
        2316632107,
        -1978335212,
        2316632084,
    }
)


def _default_runner(
    cmd: list[str],
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return run_windows_cmd(cmd, env=env, prefer_utf8=True)


def build_winget_proxy_command(
    winget_bin: str,
    action: str,
    package_id: str,
    proxy: ProxyConfig,
) -> list[str]:
    """Build a winget install/upgrade command strictly routed through the proxy."""
    return [
        winget_bin,
        action,
        "--id",
        package_id,
        "--exact",
        "--proxy",
        proxy.url,
        "--accept-package-agreements",
        "--accept-source-agreements",
        "--silent",
    ]


class WindowsPackageManager(PackageManager):
    """Installs and updates Claude Desktop and VS Code via winget --proxy."""

    def __init__(
        self,
        discovery: WindowsAppDiscovery,
        *,
        runner: CommandRunner | None = None,
        winget_bin: str | None = None,
    ) -> None:
        self.discovery = discovery
        self._runner = runner if runner is not None else _default_runner
        self._winget_bin = winget_bin

    def _resolve_winget(self) -> str:
        if self._winget_bin is not None:
            return self._winget_bin
        found = shutil.which("winget")
        if not found:
            raise RuntimeError("winget.exe not found; install Microsoft App Installer first")
        return found

    def _proxy_env(self, proxy: ProxyConfig) -> dict[str, str]:
        env = dict(os.environ)
        env["HTTP_PROXY"] = proxy.url
        env["HTTPS_PROXY"] = proxy.url
        return env

    def ensure_proxy_cli_enabled(self) -> None:
        """Enable winget --proxy CLI flag (required in winget v1.10+ on Windows 11)."""
        winget = self._resolve_winget()
        res = self._runner(
            [winget, "settings", "--enable", "ProxyCommandLineOptions"],
            None,
        )
        if res.returncode != 0:
            logger.debug(
                "winget settings --enable ProxyCommandLineOptions returned %d: %s",
                res.returncode,
                (res.stderr or res.stdout).strip(),
            )

    def _run_winget(self, action: str, package_id: str, proxy: ProxyConfig) -> None:
        self.ensure_proxy_cli_enabled()
        winget = self._resolve_winget()
        cmd = build_winget_proxy_command(winget, action, package_id, proxy)
        res = self._runner(cmd, self._proxy_env(proxy))
        if res.returncode not in WINGET_OK_CODES:
            detail = (res.stderr or res.stdout).strip()
            raise RuntimeError(f"winget {action} {package_id} failed ({res.returncode}): {detail}")

    def install_claude_desktop(self, proxy: ProxyConfig) -> None:
        """Install Anthropic.Claude strictly via winget --proxy."""
        self._run_winget("install", WINDOWS_CLAUDE_WINGET_ID, proxy)

    def update_claude_desktop(self, proxy: ProxyConfig) -> None:
        """Upgrade Anthropic.Claude strictly via winget --proxy."""
        self._run_winget("upgrade", WINDOWS_CLAUDE_WINGET_ID, proxy)

    def update_vscode(self, proxy: ProxyConfig) -> None:
        """Upgrade Microsoft.VisualStudioCode strictly via winget --proxy."""
        self._run_winget("upgrade", WINDOWS_VSCODE_WINGET_ID, proxy)

    def run_post_update_doctor(self) -> CheckResult:
        """Verify discovered Claude Desktop binary and version after update."""
        app = self.discovery.find_claude_desktop()
        if not app.installed:
            return CheckResult(
                name="claude_desktop_doctor",
                passed=False,
                detail="Claude Desktop executable not found after update",
            )
        ver = app.version or "unknown"
        return CheckResult(
            name="claude_desktop_doctor",
            passed=True,
            detail=f"Claude Desktop v{ver} verified ({len(app.executables)} executable(s))",
        )
