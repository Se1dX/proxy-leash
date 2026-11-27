"""Abstract platform driver interfaces (Ports & Adapters)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from proxy_leash.core.models import (
        CheckResult,
        DiscoveredApp,
        ProxyConfig,
        ShieldConfig,
    )


class SystemContext(ABC):
    """OS-level privilege, user profile, installation, and locking operations."""

    @abstractmethod
    def is_elevated(self) -> bool:
        """Return True if the current process runs with root/Administrator rights."""

    @abstractmethod
    def get_target_user_home(self) -> Path:
        """Return the real interactive user's home directory (SUDO_USER aware)."""

    @abstractmethod
    def get_binary_install_path(self) -> Path:
        """Return the canonical system installation path for the single binary."""

    @abstractmethod
    def ensure_self_installed(self) -> Path:
        """Install the running binary into the system path if needed."""

    @abstractmethod
    def acquire_single_instance_lock(self, lock_name: str) -> bool:
        """Acquire a kernel-level non-blocking single-instance lock."""

    @abstractmethod
    def release_single_instance_lock(self) -> None:
        """Release any held single-instance lock."""


class FirewallDriver(ABC):
    """Kernel-level outbound kill-switch driver."""

    @abstractmethod
    def apply(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        """Apply outbound firewall kill-switch rules for protected targets."""

    @abstractmethod
    def remove(self) -> None:
        """Remove all firewall rules created by Proxy Leash."""

    @abstractmethod
    def pause(self) -> None:
        """Temporarily suspend active firewall enforcement."""

    @abstractmethod
    def resume(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        """Resume suspended firewall enforcement."""

    @abstractmethod
    def is_active(self) -> bool:
        """Return True if kernel firewall rules are currently active."""

    @abstractmethod
    def verify_leak_protection(self, config: ShieldConfig) -> list[CheckResult]:
        """Run active or rule-level verification against direct internet and DNS leaks."""


class AppDiscovery(ABC):
    """Discovery of protected applications, versions, and executable trees."""

    @abstractmethod
    def find_claude_desktop(self) -> DiscoveredApp:
        """Locate Claude Desktop installation and all executable binaries."""

    @abstractmethod
    def find_vscode(self) -> DiscoveredApp:
        """Locate VS Code installation."""

    @abstractmethod
    def find_vscode_claude_extension(self) -> DiscoveredApp:
        """Locate the Claude Code VS Code extension directory and native binary."""

    @abstractmethod
    def find_claude_cli(self) -> DiscoveredApp:
        """Locate standalone Claude CLI binary if installed."""

    @abstractmethod
    def collect_target_executables(self, config: ShieldConfig) -> list[Path]:
        """Collect all executable paths that must be restricted for enabled targets."""


class PackageManager(ABC):
    """Safe proxy-routed installation and updates for target applications."""

    @abstractmethod
    def install_claude_desktop(self, proxy: ProxyConfig) -> None:
        """Install Claude Desktop strictly through the configured proxy."""

    @abstractmethod
    def update_claude_desktop(self, proxy: ProxyConfig) -> None:
        """Update Claude Desktop strictly through the configured proxy."""

    @abstractmethod
    def update_vscode(self, proxy: ProxyConfig) -> None:
        """Update VS Code strictly through the configured proxy."""

    @abstractmethod
    def run_post_update_doctor(self) -> CheckResult:
        """Run platform post-update verification (e.g. --doctor on Linux)."""


class LauncherPatcher(ABC):
    """Desktop shortcut, .desktop entry, and VS Code wrapper management."""

    @abstractmethod
    def patch_claude_desktop(self, config: ShieldConfig, app: DiscoveredApp) -> None:
        """Patch launchers/shortcuts to route Claude Desktop through Proxy Leash."""

    @abstractmethod
    def restore_claude_desktop(self) -> None:
        """Restore original launcher backups (.bak) and remove patched entries."""

    @abstractmethod
    def install_vscode_wrapper(self, config: ShieldConfig) -> Path:
        """Install the lightweight IPC-safe wrapper shim for VS Code Claude Code."""

    @abstractmethod
    def remove_vscode_wrapper(self) -> None:
        """Remove the installed VS Code wrapper shim."""

    @abstractmethod
    def heal_launchers(self, config: ShieldConfig) -> bool:
        """Re-apply launcher protection if overwritten by an application update."""


class ServiceManager(ABC):
    """OS persistence for firewall restore, self-healing, and 24/7 watchdog."""

    @abstractmethod
    def install_services(self, config: ShieldConfig) -> None:
        """Register boot-time firewall restore, self-healing, and watchdog services."""

    @abstractmethod
    def uninstall_services(self) -> None:
        """Stop and remove all registered services and scheduled tasks."""

    @abstractmethod
    def start_watchdog_detached(self) -> None:
        """Spawn the 24/7 watchdog fully detached with stdio routed to DEVNULL."""

    @abstractmethod
    def stop_watchdog(self) -> None:
        """Gracefully terminate the running watchdog instance if active."""

    @abstractmethod
    def status(self) -> list[CheckResult]:
        """Report health status of all background services and tasks."""


class Notifier(ABC):
    """Native desktop notifications for kill-switch alerts."""

    @abstractmethod
    def notify_error(self, title: str, message: str) -> None:
        """Display a high-visibility error alert over active windows."""

    @abstractmethod
    def notify_warning(self, title: str, message: str) -> None:
        """Display a warning notification."""

    @abstractmethod
    def notify_info(self, title: str, message: str) -> None:
        """Display an informational notification."""


@dataclass(frozen=True, slots=True)
class PlatformBundle:
    """Aggregated platform drivers injected into core orchestrator and watchdog."""

    name: str
    system: SystemContext
    firewall: FirewallDriver
    discovery: AppDiscovery
    packages: PackageManager
    launchers: LauncherPatcher
    services: ServiceManager
    notifier: Notifier
