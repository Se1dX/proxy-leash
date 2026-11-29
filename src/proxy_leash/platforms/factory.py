"""Platform driver factory selecting Linux, Windows, or macOS bundle."""

from __future__ import annotations

import sys

from proxy_leash.core.interfaces import PlatformBundle
from proxy_leash.platforms.linux.discovery import LinuxAppDiscovery
from proxy_leash.platforms.linux.firewall import LinuxFirewallDriver
from proxy_leash.platforms.linux.launchers import LinuxLauncherPatcher
from proxy_leash.platforms.linux.notifier import LinuxNotifier
from proxy_leash.platforms.linux.packages import LinuxPackageManager
from proxy_leash.platforms.linux.services import LinuxServiceManager
from proxy_leash.platforms.linux.system import LinuxSystemContext
from proxy_leash.platforms.macos import create_macos_bundle
from proxy_leash.platforms.windows.discovery import WindowsAppDiscovery
from proxy_leash.platforms.windows.firewall import WindowsFirewallDriver
from proxy_leash.platforms.windows.launchers import WindowsLauncherPatcher
from proxy_leash.platforms.windows.notifier import WindowsNotifier
from proxy_leash.platforms.windows.packages import WindowsPackageManager
from proxy_leash.platforms.windows.services import WindowsServiceManager
from proxy_leash.platforms.windows.system import WindowsSystemContext


def create_linux_bundle() -> PlatformBundle:
    """Build the full RED OS 8 / Linux platform driver bundle."""
    system = LinuxSystemContext()
    discovery = LinuxAppDiscovery(system)
    return PlatformBundle(
        name="linux",
        system=system,
        firewall=LinuxFirewallDriver(system),
        discovery=discovery,
        packages=LinuxPackageManager(),
        launchers=LinuxLauncherPatcher(system),
        services=LinuxServiceManager(system),
        notifier=LinuxNotifier(system),
    )


def create_windows_bundle() -> PlatformBundle:
    """Build the full Windows 10/11 platform driver bundle."""
    system = WindowsSystemContext()
    discovery = WindowsAppDiscovery(system)
    return PlatformBundle(
        name="windows",
        system=system,
        firewall=WindowsFirewallDriver(discovery),
        discovery=discovery,
        packages=WindowsPackageManager(discovery),
        launchers=WindowsLauncherPatcher(system, discovery),
        services=WindowsServiceManager(system),
        notifier=WindowsNotifier(),
    )


def create_platform_bundle(platform_name: str | None = None) -> PlatformBundle:
    """Create the appropriate PlatformBundle for the active or requested OS."""
    plat = sys.platform if platform_name is None else platform_name
    if plat == "win32":
        return create_windows_bundle()
    if plat.startswith("linux"):
        return create_linux_bundle()
    if plat == "darwin":
        return create_macos_bundle()
    raise NotImplementedError(f"Unsupported platform: {plat}")
