"""Windows Task Scheduler (ONLOGON HIGHEST) and HKCU Run watchdog persistence."""

from __future__ import annotations

import contextlib
import logging
import shutil
import subprocess
import sys
from typing import TYPE_CHECKING

import psutil

from proxy_leash.core.interfaces import ServiceManager
from proxy_leash.core.models import CheckResult

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from proxy_leash.core.models import ShieldConfig
    from proxy_leash.platforms.windows.system import WindowsSystemContext

    CommandRunner = Callable[[list[str]], subprocess.CompletedProcess[str]]

logger = logging.getLogger("proxy_leash.windows.services")

HEAL_TASK_NAME = "ProxyLeash_AutoHeal"
RUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAME = "ProxyLeashWatchdog"


def _default_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        creationflags=flags,
    )


def build_schtasks_create_command(
    schtasks_bin: str,
    binary_path: Path,
    *,
    task_name: str = HEAL_TASK_NAME,
) -> list[str]:
    """Build schtasks command creating an ONLOGON HIGHEST auto-heal/firewall task."""
    return [
        schtasks_bin,
        "/Create",
        "/TN",
        task_name,
        "/SC",
        "ONLOGON",
        "/RL",
        "HIGHEST",
        "/TR",
        f'"{binary_path}" --internal-heal',
        "/F",
    ]


class WindowsServiceManager(ServiceManager):
    """Manages Windows Task Scheduler auto-heal task and HKCU Run 24/7 Watchdog."""

    def __init__(
        self,
        system: WindowsSystemContext,
        *,
        runner: CommandRunner | None = None,
        schtasks_bin: str | None = None,
    ) -> None:
        self.system = system
        self._runner = runner if runner is not None else _default_runner
        self._schtasks_bin = schtasks_bin

    def _resolve_schtasks(self) -> str | None:
        if self._schtasks_bin is not None:
            return self._schtasks_bin
        return shutil.which("schtasks")

    def _set_hkcu_run(self, command: str) -> None:
        if sys.platform != "win32":
            return
        import winreg

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH) as key:
            winreg.SetValueEx(key, RUN_VALUE_NAME, 0, winreg.REG_SZ, command)

    def _delete_hkcu_run(self) -> None:
        if sys.platform != "win32":
            return
        import winreg

        with (
            contextlib.suppress(OSError),
            winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                RUN_REG_PATH,
                0,
                winreg.KEY_SET_VALUE,
            ) as key,
        ):
            winreg.DeleteValue(key, RUN_VALUE_NAME)

    def _has_hkcu_run(self) -> bool:
        if sys.platform != "win32":
            return False
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH) as key:
                value, _ = winreg.QueryValueEx(key, RUN_VALUE_NAME)
                return isinstance(value, str) and "--internal-watchdog" in value
        except OSError:
            return False

    def install_services(self, config: ShieldConfig) -> None:
        """Register ONLOGON auto-heal scheduled task and HKCU Run watchdog entry."""
        _ = config
        binary = self.system.get_binary_install_path()
        schtasks = self._resolve_schtasks()
        if schtasks:
            cmd = build_schtasks_create_command(schtasks, binary)
            res = self._runner(cmd)
            if res.returncode != 0:
                logger.warning(
                    "Failed to register Task Scheduler task %s: %s",
                    HEAL_TASK_NAME,
                    (res.stderr or res.stdout).strip(),
                )

        self._set_hkcu_run(f'"{binary}" --internal-watchdog')
        logger.info("Installed Windows Task Scheduler and HKCU Run persistence")

    def uninstall_services(self) -> None:
        """Stop watchdog and remove Task Scheduler task + HKCU Run entry."""
        self.stop_watchdog()
        schtasks = self._resolve_schtasks()
        if schtasks:
            self._runner([schtasks, "/Delete", "/TN", HEAL_TASK_NAME, "/F"])
        self._delete_hkcu_run()
        logger.info("Removed Windows Task Scheduler and HKCU Run persistence")

    def start_watchdog_detached(self) -> None:
        """Spawn --internal-watchdog fully detached with no console window."""
        binary = self.system.get_binary_install_path()
        if not binary.exists():
            return
        flags = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
        with contextlib.suppress(OSError):
            subprocess.Popen(
                [str(binary), "--internal-watchdog"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                creationflags=flags,
            )

    def stop_watchdog(self) -> None:
        """Terminate running proxy-leash --internal-watchdog processes."""
        for proc in psutil.process_iter(attrs=["pid", "cmdline"]):
            with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                cmdline = proc.info.get("cmdline") or []
                if "--internal-watchdog" in cmdline:
                    proc.terminate()
                    with contextlib.suppress(psutil.TimeoutExpired):
                        proc.wait(timeout=2.0)

    def status(self) -> list[CheckResult]:
        """Report health of Task Scheduler auto-heal, HKCU Run, and Watchdog."""
        checks: list[CheckResult] = []
        task_ok = False
        schtasks = self._resolve_schtasks()
        if schtasks:
            res = self._runner([schtasks, "/Query", "/TN", HEAL_TASK_NAME])
            task_ok = res.returncode == 0
        checks.append(
            CheckResult(
                name="windows_task_scheduler",
                passed=task_ok,
                detail=(
                    f"Task {HEAL_TASK_NAME} registered"
                    if task_ok
                    else f"Task {HEAL_TASK_NAME} not found"
                ),
            )
        )
        run_ok = self._has_hkcu_run()
        checks.append(
            CheckResult(
                name="windows_hkcu_run",
                passed=run_ok,
                detail="HKCU Run Watchdog autostart registered" if run_ok else "Not registered",
            )
        )
        watchdog_running = False
        for proc in psutil.process_iter(attrs=["cmdline"]):
            with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                if "--internal-watchdog" in (proc.info.get("cmdline") or []):
                    watchdog_running = True
                    break
        checks.append(
            CheckResult(
                name="watchdog_running",
                passed=watchdog_running,
                detail="24/7 Watchdog active" if watchdog_running else "Watchdog not running",
            )
        )
        return checks
