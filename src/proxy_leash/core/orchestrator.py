"""Core orchestrator coordinating all 5 management workflows and internal launch modes."""

from __future__ import annotations

import contextlib
import logging
import subprocess
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from proxy_leash.constants import APP_DISPLAY_NAME
from proxy_leash.core.env_sync import (
    build_chromium_flags,
    cleanup_chromium_singleton_locks,
    get_claude_profile_dirs,
    merge_process_env,
    sync_electron_locale,
)
from proxy_leash.core.geoip import GeoIPChecker
from proxy_leash.core.models import (
    CheckResult,
    DiscoveredApp,
    GeoDecision,
    ProxyDetectionResult,
    ShieldConfig,
)
from proxy_leash.core.proxy import ProxyRegistry, is_port_open
from proxy_leash.core.vscode_isolation import VSCodeIsolationManager
from proxy_leash.core.watchdog import (
    ClassifiedProcess,
    TargetKind,
    kill_process_tree,
    scan_protected_processes,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

    from proxy_leash.core.config import ConfigManager
    from proxy_leash.core.interfaces import PlatformBundle

logger = logging.getLogger("proxy_leash.orchestrator")


@dataclass(frozen=True, slots=True)
class EnvironmentSnapshot:
    """Read-only snapshot of installed target apps and detected local proxies."""

    claude_desktop: DiscoveredApp
    vscode: DiscoveredApp
    vscode_claude_ext: DiscoveredApp
    claude_cli: DiscoveredApp
    detected_proxies: tuple[ProxyDetectionResult, ...]
    best_proxy: ProxyDetectionResult | None


@dataclass(slots=True)
class OperationReport:
    """Structured outcome of an install, update, or uninstall workflow."""

    success: bool
    summary: str
    checks: list[CheckResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class HealthReport:
    """Full diagnostic report returned by Workflow 3 (Health Check)."""

    config: ShieldConfig
    firewall_active: bool
    proxy_reachable: bool
    geo_decision: GeoDecision | None
    checks: list[CheckResult]
    protected_executables: list[Path]
    running_targets: list[ClassifiedProcess]

    @property
    def overall_ok(self) -> bool:
        """Return True when all checks, firewall, proxy, and Geo-IP checks pass."""
        if not self.config.enabled:
            return False
        geo_ok = self.geo_decision is not None and self.geo_decision.allowed
        return (
            self.firewall_active
            and self.proxy_reachable
            and geo_ok
            and all(check.passed for check in self.checks)
        )


def _select_desktop_executable(app: DiscoveredApp, *, platform_name: str = "") -> Path | None:
    if platform_name == "windows":
        import os
        from pathlib import Path

        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            alias = Path(local_app) / "Microsoft" / "WindowsApps" / "claude-desktop.exe"
            if alias.exists():
                return alias

    for candidate in app.executables:
        if candidate.name.lower() in {
            "claude.exe",
            "claude-desktop",
            "claude-desktop-unofficial",
        }:
            return candidate
    return app.executables[0] if app.executables else None


class ShieldOrchestrator:
    """Coordinates Zero-Trust installation, safe updates, health checks, and teardown."""

    def __init__(
        self,
        platform: PlatformBundle,
        config_manager: ConfigManager,
        *,
        proxy_registry: ProxyRegistry | None = None,
        geo_checker: GeoIPChecker | None = None,
        port_checker: Callable[[str, int], bool] | None = None,
        process_scanner: Callable[[ShieldConfig], list[ClassifiedProcess]] | None = None,
        process_killer: Callable[[int], list[int]] | None = None,
        process_spawner: Callable[[list[str], dict[str, str]], int] | None = None,
    ) -> None:
        self.platform = platform
        self.config_manager = config_manager
        self.proxy_registry = proxy_registry if proxy_registry is not None else ProxyRegistry()
        self.geo_checker = geo_checker if geo_checker is not None else GeoIPChecker()
        self._port_checker = (
            port_checker
            if port_checker is not None
            else (lambda host, port: is_port_open(host, port, timeout=0.5))
        )
        self._process_scanner = (
            process_scanner if process_scanner is not None else scan_protected_processes
        )
        self._process_killer = process_killer if process_killer is not None else kill_process_tree
        self._process_spawner = process_spawner

    def _vscode_manager(self) -> VSCodeIsolationManager:
        user_home = self.platform.system.get_target_user_home()
        plat_name = "win32" if self.platform.name == "windows" else "linux"
        return VSCodeIsolationManager(user_home, platform_name=plat_name)

    def _fix_linux_user_ownership(self, paths: Sequence[Path]) -> None:
        chown_fn = getattr(self.platform.system, "chown_to_target_user", None)
        if callable(chown_fn):
            for path in paths:
                if path.exists():
                    chown_fn(path)

    def _verify_proxy_and_geo(self, config: ShieldConfig) -> tuple[bool, GeoDecision]:
        if not self._port_checker(config.proxy.host, config.proxy.port):
            return (
                False,
                GeoDecision(
                    allowed=False,
                    reason=f"Proxy {config.proxy.host}:{config.proxy.port} is unreachable",
                    geo=None,
                ),
            )
        self.geo_checker.endpoints = tuple(config.watchdog.geoip_endpoints)
        decision = self.geo_checker.check(config.proxy, config.geo_fencing)
        return (True, decision)

    def stop_running_claude_desktop(self, config: ShieldConfig) -> list[int]:
        """Safely terminate running Claude Desktop processes without touching VS Code."""
        killed: list[int] = []
        for item in self._process_scanner(config):
            if item.kind in {TargetKind.CLAUDE_DESKTOP_MAIN, TargetKind.CLAUDE_DESKTOP_CHILD}:
                killed.extend(self._process_killer(item.snapshot.pid))
        return killed

    def inspect_environment(self) -> EnvironmentSnapshot:
        """Discover installed target apps and running local proxy clients."""
        detected = tuple(self.proxy_registry.detect_all())
        best = self.proxy_registry.detect_best()
        return EnvironmentSnapshot(
            claude_desktop=self.platform.discovery.find_claude_desktop(),
            vscode=self.platform.discovery.find_vscode(),
            vscode_claude_ext=self.platform.discovery.find_vscode_claude_extension(),
            claude_cli=self.platform.discovery.find_claude_cli(),
            detected_proxies=detected,
            best_proxy=best,
        )

    def install_or_configure(
        self,
        config: ShieldConfig,
        *,
        install_missing_claude: bool = False,
        update_existing_claude: bool = False,
    ) -> OperationReport:
        """Workflow 1: Install/configure Zero-Trust protection for selected targets."""
        checks: list[CheckResult] = []
        warnings: list[str] = []

        self.platform.services.stop_watchdog()
        self.platform.system.ensure_self_installed()

        # Smart Claude Desktop availability dispatcher
        claude_app = DiscoveredApp(name="Claude Desktop", installed=False)
        if config.targets.claude_desktop:
            claude_app = self.platform.discovery.find_claude_desktop()
            if not claude_app.installed and install_missing_claude:
                proxy_ok, geo_decision = self._verify_proxy_and_geo(config)
                if not proxy_ok or not geo_decision.allowed:
                    return OperationReport(
                        success=False,
                        summary=f"Cannot install Claude Desktop: {geo_decision.reason}",
                        checks=[CheckResult("proxy_geo_gate", False, geo_decision.reason)],
                    )
                self.platform.packages.install_claude_desktop(config.proxy)
                claude_app = self.platform.discovery.find_claude_desktop()
            elif claude_app.installed and update_existing_claude:
                proxy_ok, geo_decision = self._verify_proxy_and_geo(config)
                if not proxy_ok or not geo_decision.allowed:
                    return OperationReport(
                        success=False,
                        summary=f"Cannot update Claude Desktop: {geo_decision.reason}",
                        checks=[CheckResult("proxy_geo_gate", False, geo_decision.reason)],
                    )
                self.stop_running_claude_desktop(config)
                self.platform.packages.update_claude_desktop(config.proxy)
                claude_app = self.platform.discovery.find_claude_desktop()

            if not claude_app.installed:
                warnings.append(
                    "Claude Desktop is not installed yet; firewall & services will protect it "
                    "once installed."
                )

        # Best-effort Geo-IP check for TZ synchronization
        detected_country: str | None = None
        proxy_ok, geo_decision = self._verify_proxy_and_geo(config)
        if proxy_ok and geo_decision.geo is not None:
            detected_country = geo_decision.geo.country_code
            checks.append(
                CheckResult(
                    name="proxy_geoip",
                    passed=geo_decision.allowed,
                    detail=(
                        f"{geo_decision.geo.ip} ({geo_decision.geo.country_code}) - "
                        f"{geo_decision.reason}"
                    ),
                )
            )
        else:
            warnings.append(f"Proxy/Geo-IP warning: {geo_decision.reason}")

        # Refresh cached paths and persist config atomically
        executables = self.platform.discovery.collect_target_executables(config)
        config.enabled = True
        config.installed_paths.claude_desktop_root = (
            str(claude_app.root_path) if claude_app.root_path is not None else None
        )
        vscode_ext = self.platform.discovery.find_vscode_claude_extension()
        config.installed_paths.vscode_ext_dirs = (
            [str(vscode_ext.root_path)] if vscode_ext.root_path is not None else []
        )
        self.config_manager.save(config)

        # Apply kernel kill-switch
        self.platform.firewall.apply(config, executables)
        checks.append(
            CheckResult(
                name="firewall_applied",
                passed=True,
                detail=f"Kernel kill-switch active ({len(executables)} executable(s))",
            )
        )

        # Patch Claude Desktop launchers if target enabled and installed
        if config.targets.claude_desktop and claude_app.installed:
            self.platform.launchers.patch_claude_desktop(config, claude_app)
            checks.append(
                CheckResult(
                    name="claude_desktop_launcher",
                    passed=True,
                    detail="Claude Desktop launcher patched",
                )
            )

        # Configure surgical VS Code Claude Code isolation
        if config.targets.vscode_claude_code:
            wrapper_path = self.platform.launchers.install_vscode_wrapper(config)
            vscode_mgr = self._vscode_manager()
            vscode_mgr.apply(config, wrapper_path, detected_country=detected_country)
            self._fix_linux_user_ownership(
                [
                    vscode_mgr.vscode_settings_path.parent,
                    vscode_mgr.vscode_settings_path,
                    vscode_mgr.claude_settings_path.parent,
                    vscode_mgr.claude_settings_path,
                ]
            )
            checks.extend(vscode_mgr.verify(config, expected_wrapper=wrapper_path))

        # Install persistence services and start 24/7 Watchdog
        self.platform.services.install_services(config)
        self.platform.services.start_watchdog_detached()
        checks.append(
            CheckResult(
                name="background_services",
                passed=True,
                detail="Persistence services installed and 24/7 Watchdog started",
            )
        )

        return OperationReport(
            success=True,
            summary=f"{APP_DISPLAY_NAME} protection installed and active.",
            checks=checks,
            warnings=warnings,
        )

    def safe_update_apps(
        self,
        *,
        update_claude: bool = True,
        update_vscode: bool = False,
    ) -> OperationReport:
        """Workflow 2: Safely install or update Claude / VS Code strictly through proxy."""
        config = self.config_manager.load_or_default()
        proxy_ok, geo_decision = self._verify_proxy_and_geo(config)
        if not proxy_ok or not geo_decision.allowed:
            return OperationReport(
                success=False,
                summary=f"Safe update aborted: {geo_decision.reason}",
                checks=[CheckResult("proxy_geo_gate", False, geo_decision.reason)],
            )

        checks: list[CheckResult] = [
            CheckResult(
                name="proxy_geo_gate",
                passed=True,
                detail=geo_decision.reason,
            )
        ]

        if update_claude:
            self.stop_running_claude_desktop(config)
            app = self.platform.discovery.find_claude_desktop()
            if app.installed:
                self.platform.packages.update_claude_desktop(config.proxy)
                checks.append(
                    CheckResult("claude_update", True, "Claude Desktop upgraded via proxy")
                )
            else:
                self.platform.packages.install_claude_desktop(config.proxy)
                checks.append(
                    CheckResult("claude_install", True, "Claude Desktop installed via proxy")
                )

        if update_vscode:
            self.platform.packages.update_vscode(config.proxy)
            checks.append(CheckResult("vscode_update", True, "VS Code upgraded via proxy"))

        # Re-bind protection after update (refreshes MSIX paths, firewall rules, launchers)
        rebind = self.install_or_configure(config)
        checks.extend(rebind.checks)

        if update_claude:
            checks.append(self.platform.packages.run_post_update_doctor())

        overall_ok = all(check.passed for check in checks)
        return OperationReport(
            success=overall_ok,
            summary="Safe update completed and protection re-bound."
            if overall_ok
            else "Safe update finished with warnings/errors.",
            checks=checks,
            warnings=rebind.warnings,
        )

    def run_health_check(self) -> HealthReport:
        """Workflow 3: Full diagnostics, leak test, Geo-IP probe, and active targets."""
        config = self.config_manager.load_or_default()
        checks: list[CheckResult] = [
            CheckResult(
                name="config_loaded",
                passed=self.config_manager.exists(),
                detail=(
                    f"Loaded {self.config_manager.path} (enabled={config.enabled})"
                    if self.config_manager.exists()
                    else f"Config not installed yet ({self.config_manager.path})"
                ),
            )
        ]

        firewall_active = self.platform.firewall.is_active()
        checks.extend(self.platform.firewall.verify_leak_protection(config))

        proxy_reachable, geo_decision = self._verify_proxy_and_geo(config)
        if geo_decision.geo is not None:
            geo_detail = (
                f"IP={geo_decision.geo.ip}, Country={geo_decision.geo.country_code}, "
                f"Provider={geo_decision.geo.provider} ({geo_decision.reason})"
            )
        else:
            geo_detail = geo_decision.reason
        checks.append(
            CheckResult(
                name="proxy_and_geoip",
                passed=proxy_reachable and geo_decision.allowed,
                detail=geo_detail,
            )
        )

        if config.targets.vscode_claude_code:
            checks.extend(self._vscode_manager().verify(config))

        checks.extend(self.platform.services.status())

        executables = self.platform.discovery.collect_target_executables(config)
        running_targets = self._process_scanner(config)
        return HealthReport(
            config=config,
            firewall_active=firewall_active,
            proxy_reachable=proxy_reachable,
            geo_decision=geo_decision,
            checks=checks,
            protected_executables=executables,
            running_targets=running_targets,
        )

    def toggle_protection(self, *, enable: bool | None = None) -> bool:
        """Workflow 4: Temporarily pause or resume firewall & watchdog enforcement."""
        config = self.config_manager.load_or_default()
        target_state = (not config.enabled) if enable is None else enable
        config.enabled = target_state

        if target_state:
            executables = self.platform.discovery.collect_target_executables(config)
            self.platform.firewall.resume(config, executables)
            self.config_manager.save(config)
            self.platform.services.start_watchdog_detached()
            logger.info("Protection RESUMED")
        else:
            self.platform.firewall.pause()
            self.config_manager.save(config)
            logger.info("Protection PAUSED")

        return target_state

    def uninstall(self) -> OperationReport:
        """Workflow 5: Remove firewall, services, wrappers, and restore original backups."""
        checks: list[CheckResult] = []

        self.platform.services.uninstall_services()
        checks.append(CheckResult("services_removed", True, "Background services removed"))

        self.platform.firewall.remove()
        checks.append(CheckResult("firewall_removed", True, "Firewall kill-switch rules removed"))

        self.platform.launchers.restore_claude_desktop()
        self.platform.launchers.remove_vscode_wrapper()
        checks.append(CheckResult("launchers_restored", True, "Desktop launchers restored"))

        vscode_mgr = self._vscode_manager()
        vscode_mgr.restore()
        self._fix_linux_user_ownership(
            [vscode_mgr.vscode_settings_path, vscode_mgr.claude_settings_path]
        )
        checks.append(
            CheckResult("vscode_restored", True, "VS Code & Claude settings restored from backups")
        )

        with contextlib.suppress(OSError):
            if self.config_manager.path.exists():
                self.config_manager.path.unlink()
        checks.append(CheckResult("config_removed", True, "Configuration removed"))

        return OperationReport(
            success=True,
            summary=f"{APP_DISPLAY_NAME} uninstalled and factory settings restored.",
            checks=checks,
        )

    def apply_firewall_from_config(self) -> bool:
        """Internal boot mode (--internal-apply-firewall)."""
        if not self.config_manager.exists():
            return False
        config = self.config_manager.load()
        if not config.enabled:
            return False
        executables = self.platform.discovery.collect_target_executables(config)
        self.platform.firewall.apply(config, executables)
        return True

    def heal_from_config(self) -> bool:
        """Internal self-healing mode (--internal-heal) after dnf/MSIX updates."""
        if not self.config_manager.exists():
            return False
        config = self.config_manager.load()
        if not config.enabled:
            return False
        executables = self.platform.discovery.collect_target_executables(config)
        self.platform.firewall.apply(config, executables)
        self.platform.launchers.heal_launchers(config)
        self.platform.services.start_watchdog_detached()
        return True

    def launch_claude_desktop_protected(self, extra_args: Sequence[str] = ()) -> int:
        """Internal preflight launcher (--internal-launch-desktop)."""
        config = self.config_manager.load_or_default()
        if config.enabled:
            proxy_ok, geo_decision = self._verify_proxy_and_geo(config)
            if not proxy_ok or not geo_decision.allowed:
                self.platform.notifier.notify_error(
                    f"{APP_DISPLAY_NAME}: Launch Blocked",
                    f"Cannot start Claude Desktop safely: {geo_decision.reason}. "
                    "Enable your proxy tunnel and check exit region.",
                )
                return 1
            detected_country = geo_decision.geo.country_code if geo_decision.geo else None
        else:
            detected_country = None

        app = self.platform.discovery.find_claude_desktop()
        primary_exe = _select_desktop_executable(app, platform_name=self.platform.name)
        if primary_exe is None:
            self.platform.notifier.notify_error(
                f"{APP_DISPLAY_NAME}: Claude Desktop Not Found",
                "Claude Desktop executable could not be located on this machine.",
            )
            return 1

        # Environment hygiene before launch
        user_home = self.platform.system.get_target_user_home()
        plat_name = "win32" if self.platform.name == "windows" else "linux"
        profile_dirs = get_claude_profile_dirs(user_home, platform_name=plat_name)
        cleanup_chromium_singleton_locks(profile_dirs)
        if config.geo_fencing.enforce_locale:
            for profile_dir in profile_dirs:
                prefs = profile_dir / "Preferences"
                if prefs.is_file():
                    sync_electron_locale(prefs, locale=config.geo_fencing.enforce_locale)

        self.platform.services.start_watchdog_detached()

        flags = (
            build_chromium_flags(config.proxy, locale=config.geo_fencing.enforce_locale)
            if config.enabled
            else []
        )
        cmd = [str(primary_exe), *flags, *extra_args]
        env = merge_process_env(config, detected_country=detected_country)

        if self._process_spawner is not None:
            return self._process_spawner(cmd, env)

        proc = subprocess.Popen(cmd, env=env)
        return 0 if proc.pid > 0 else 1
