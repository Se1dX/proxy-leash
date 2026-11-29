"""Linux systemd service, systemd.path self-healer, and user watchdog management."""

from __future__ import annotations

import contextlib
import logging
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import psutil

from proxy_leash.constants import LINUX_CLAUDE_DESKTOP_FILE
from proxy_leash.core.interfaces import ServiceManager
from proxy_leash.core.models import CheckResult

if TYPE_CHECKING:
    from collections.abc import Callable

    from proxy_leash.core.models import ShieldConfig
    from proxy_leash.platforms.linux.system import LinuxSystemContext

    CommandRunner = Callable[[list[str]], subprocess.CompletedProcess[str]]

logger = logging.getLogger("proxy_leash.linux.services")

SYSTEMD_DIR = Path("/etc/systemd/system")
FIREWALL_SERVICE_NAME = "proxy-leash-firewall.service"
HEAL_PATH_NAME = "proxy-leash-heal.path"
HEAL_SERVICE_NAME = "proxy-leash-heal.service"
AUTOSTART_DESKTOP_NAME = "proxy-leash-watchdog.desktop"


def _default_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def render_firewall_service_unit(binary_path: Path) -> str:
    """Render systemd oneshot service restoring iptables/ip6tables rules on boot."""
    return (
        "[Unit]\n"
        "Description=Proxy Leash Kernel Kill-Switch Firewall Restore\n"
        "After=network-pre.target firewalld.service\n"
        "Before=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStart={binary_path.as_posix()} --internal-apply-firewall\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def render_heal_path_unit(desktop_file: Path = LINUX_CLAUDE_DESKTOP_FILE) -> str:
    """Render systemd.path unit monitoring claude-desktop .desktop for dnf overwrites."""
    return (
        "[Unit]\n"
        "Description=Watch Claude Desktop .desktop entry for package updates\n"
        "\n"
        "[Path]\n"
        f"PathChanged={desktop_file.as_posix()}\n"
        f"Unit={HEAL_SERVICE_NAME}\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def render_heal_service_unit(binary_path: Path) -> str:
    """Render systemd service triggered by proxy-leash-heal.path."""
    return (
        "[Unit]\n"
        "Description=Self-heal Proxy Leash .desktop launcher entries\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={binary_path.as_posix()} --internal-heal\n"
    )


def render_watchdog_autostart_desktop(binary_path: Path) -> str:
    """Render XDG autostart entry starting the 24/7 Watchdog inside user GUI session."""
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Proxy Leash Watchdog\n"
        "Comment=24/7 Zero-Trust proxy tunnel and Geo-Fencing monitor\n"
        f"Exec={binary_path.as_posix()} --internal-watchdog\n"
        "Terminal=false\n"
        "Hidden=false\n"
        "X-GNOME-Autostart-enabled=true\n"
    )


class LinuxServiceManager(ServiceManager):
    """Manages systemd boot/self-heal units and user-session 24/7 Watchdog."""

    def __init__(
        self,
        system: LinuxSystemContext,
        *,
        systemd_dir: Path = SYSTEMD_DIR,
        desktop_file: Path = LINUX_CLAUDE_DESKTOP_FILE,
        runner: CommandRunner | None = None,
    ) -> None:
        self.system = system
        self.systemd_dir = systemd_dir
        self.desktop_file = desktop_file
        self._runner = runner if runner is not None else _default_runner

    @property
    def autostart_path(self) -> Path:
        """Return user XDG autostart .desktop path for Watchdog."""
        return self.system.get_target_user_home() / ".config" / "autostart" / AUTOSTART_DESKTOP_NAME

    def _run_systemctl(self, *args: str) -> subprocess.CompletedProcess[str] | None:
        systemctl = shutil.which("systemctl")
        if not systemctl:
            return None
        return self._runner([systemctl, *args])

    def install_services(self, config: ShieldConfig) -> None:
        """Install systemd firewall restore, .desktop self-healer, and user watchdog."""
        binary = self.system.get_binary_install_path()
        self.systemd_dir.mkdir(parents=True, exist_ok=True)

        (self.systemd_dir / FIREWALL_SERVICE_NAME).write_text(
            render_firewall_service_unit(binary),
            encoding="utf-8",
            newline="\n",
        )
        if config.targets.claude_desktop:
            (self.systemd_dir / HEAL_PATH_NAME).write_text(
                render_heal_path_unit(self.desktop_file),
                encoding="utf-8",
                newline="\n",
            )
            (self.systemd_dir / HEAL_SERVICE_NAME).write_text(
                render_heal_service_unit(binary),
                encoding="utf-8",
                newline="\n",
            )

        self.autostart_path.parent.mkdir(parents=True, exist_ok=True)
        self.autostart_path.write_text(
            render_watchdog_autostart_desktop(binary),
            encoding="utf-8",
            newline="\n",
        )
        self.system.chown_to_target_user(self.autostart_path.parent)
        self.system.chown_to_target_user(self.autostart_path)

        self._run_systemctl("daemon-reload")
        self._run_systemctl("enable", FIREWALL_SERVICE_NAME)
        if config.targets.claude_desktop:
            self._run_systemctl("enable", "--now", HEAL_PATH_NAME)
        logger.info("Installed Linux systemd and XDG autostart services")

    def uninstall_services(self) -> None:
        """Stop watchdog and disable/remove all systemd and autostart units."""
        self.stop_watchdog()
        self._run_systemctl("disable", "--now", HEAL_PATH_NAME)
        self._run_systemctl("disable", FIREWALL_SERVICE_NAME)

        for name in (FIREWALL_SERVICE_NAME, HEAL_PATH_NAME, HEAL_SERVICE_NAME):
            (self.systemd_dir / name).unlink(missing_ok=True)
        self.autostart_path.unlink(missing_ok=True)
        self._run_systemctl("daemon-reload")
        logger.info("Removed Linux systemd and XDG autostart services")

    def start_watchdog_detached(self) -> None:
        """Launch --internal-watchdog fully detached with all stdio closed."""
        binary = self.system.get_binary_install_path()
        if not binary.exists():
            return
        with contextlib.suppress(OSError):
            subprocess.Popen(
                [str(binary), "--internal-watchdog"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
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
        """Report installation and runtime status of systemd units and watchdog."""
        checks: list[CheckResult] = []
        fw_unit = self.systemd_dir / FIREWALL_SERVICE_NAME
        checks.append(
            CheckResult(
                name="systemd_firewall_service",
                passed=fw_unit.is_file(),
                detail=f"{fw_unit} installed" if fw_unit.is_file() else "Not installed",
            )
        )
        heal_unit = self.systemd_dir / HEAL_PATH_NAME
        checks.append(
            CheckResult(
                name="systemd_heal_path",
                passed=heal_unit.is_file(),
                detail=f"{heal_unit} installed" if heal_unit.is_file() else "Not installed",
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
