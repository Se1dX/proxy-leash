"""Unit tests for ShieldOrchestrator workflows and preflight launch gate."""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx

from proxy_leash.core.config import ConfigManager
from proxy_leash.core.geoip import GeoIPChecker
from proxy_leash.core.interfaces import (
    AppDiscovery,
    FirewallDriver,
    LauncherPatcher,
    Notifier,
    PackageManager,
    PlatformBundle,
    ServiceManager,
    SystemContext,
)
from proxy_leash.core.models import (
    CheckResult,
    DiscoveredApp,
    ProxyConfig,
    ShieldConfig,
    TargetsConfig,
)
from proxy_leash.core.orchestrator import ShieldOrchestrator

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path


class _FakeSystem(SystemContext):
    def __init__(self, home: Path) -> None:
        self._home = home

    def is_elevated(self) -> bool:
        return True

    def get_target_user_home(self) -> Path:
        return self._home

    def get_binary_install_path(self) -> Path:
        return self._home / "proxy-leash"

    def ensure_self_installed(self) -> Path:
        return self._home / "proxy-leash"

    def acquire_single_instance_lock(self, lock_name: str) -> bool:
        return True

    def release_single_instance_lock(self) -> None:
        pass


class _FakeFirewall(FirewallDriver):
    def __init__(self) -> None:
        self.active = False
        self.applied_exes: list[Path] = []

    def apply(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        self.active = True
        self.applied_exes = list(target_executables)

    def remove(self) -> None:
        self.active = False

    def pause(self) -> None:
        self.active = False

    def resume(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        self.active = True

    def is_active(self) -> bool:
        return self.active

    def verify_leak_protection(self, config: ShieldConfig) -> list[CheckResult]:
        return [CheckResult("fake_fw", self.active, "ok" if self.active else "inactive")]


class _FakeDiscovery(AppDiscovery):
    def __init__(self, claude_exe: Path | None, ext_exe: Path | None) -> None:
        self.claude_exe = claude_exe
        self.ext_exe = ext_exe

    def find_claude_desktop(self) -> DiscoveredApp:
        if self.claude_exe is None:
            return DiscoveredApp("Claude Desktop", installed=False)
        return DiscoveredApp(
            "Claude Desktop",
            installed=True,
            version="1.0.0",
            root_path=self.claude_exe.parent,
            executables=(self.claude_exe,),
        )

    def find_vscode(self) -> DiscoveredApp:
        return DiscoveredApp("vscode", installed=True, version="1.95")

    def find_vscode_claude_extension(self) -> DiscoveredApp:
        if self.ext_exe is None:
            return DiscoveredApp("anthropic.claude-code", installed=False)
        return DiscoveredApp(
            "anthropic.claude-code",
            installed=True,
            version="2.0.0",
            root_path=self.ext_exe.parent,
            executables=(self.ext_exe,),
        )

    def find_claude_cli(self) -> DiscoveredApp:
        return DiscoveredApp("claude-cli", installed=False)

    def collect_target_executables(self, config: ShieldConfig) -> list[Path]:
        out: list[Path] = []
        if config.targets.claude_desktop and self.claude_exe is not None:
            out.append(self.claude_exe)
        if config.targets.vscode_claude_code and self.ext_exe is not None:
            out.append(self.ext_exe)
        return out


class _FakePackages(PackageManager):
    def __init__(self, discovery: _FakeDiscovery, install_target: Path) -> None:
        self.discovery = discovery
        self.install_target = install_target
        self.actions: list[str] = []

    def install_claude_desktop(self, proxy: ProxyConfig) -> None:
        self.actions.append("install_claude")
        self.discovery.claude_exe = self.install_target

    def update_claude_desktop(self, proxy: ProxyConfig) -> None:
        self.actions.append("update_claude")

    def update_vscode(self, proxy: ProxyConfig) -> None:
        self.actions.append("update_vscode")

    def run_post_update_doctor(self) -> CheckResult:
        return CheckResult("doctor", True, "healthy")


class _FakeLaunchers(LauncherPatcher):
    def __init__(self, wrapper_path: Path) -> None:
        self.wrapper_path = wrapper_path
        self.desktop_patched = False
        self.wrapper_installed = False

    def patch_claude_desktop(self, config: ShieldConfig, app: DiscoveredApp) -> None:
        self.desktop_patched = True

    def restore_claude_desktop(self) -> None:
        self.desktop_patched = False

    def install_vscode_wrapper(self, config: ShieldConfig) -> Path:
        self.wrapper_installed = True
        return self.wrapper_path

    def remove_vscode_wrapper(self) -> None:
        self.wrapper_installed = False

    def heal_launchers(self, config: ShieldConfig) -> bool:
        return True


class _FakeServices(ServiceManager):
    def __init__(self) -> None:
        self.installed = False
        self.watchdog_started = False

    def install_services(self, config: ShieldConfig) -> None:
        self.installed = True

    def uninstall_services(self) -> None:
        self.installed = False
        self.watchdog_started = False

    def start_watchdog_detached(self) -> None:
        self.watchdog_started = True

    def stop_watchdog(self) -> None:
        self.watchdog_started = False

    def status(self) -> list[CheckResult]:
        return [CheckResult("watchdog", self.watchdog_started, "ok")]


class _FakeNotifier(Notifier):
    def __init__(self) -> None:
        self.errors: list[tuple[str, str]] = []

    def notify_error(self, title: str, message: str) -> None:
        self.errors.append((title, message))

    def notify_warning(self, title: str, message: str) -> None:
        pass

    def notify_info(self, title: str, message: str) -> None:
        pass


def _make_geo(country: str) -> GeoIPChecker:
    def _handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f'{{"ip":"198.51.100.5","country":"{country}"}}')

    checker = GeoIPChecker()
    orig = checker.lookup
    checker.lookup = lambda proxy, *, transport=None: orig(  # type: ignore[method-assign]
        proxy, transport=httpx.MockTransport(_handler)
    )
    return checker


def _build_orchestrator(
    tmp_path: Path,
    *,
    claude_installed: bool = True,
    country: str = "GB",
    proxy_open: bool = True,
    spawner_capture: list[tuple[list[str], dict[str, str]]] | None = None,
) -> tuple[ShieldOrchestrator, _FakeFirewall, _FakePackages, _FakeLaunchers, _FakeNotifier]:
    claude_exe = tmp_path / "app" / "claude.exe"
    claude_exe.parent.mkdir(parents=True, exist_ok=True)
    claude_exe.write_bytes(b"MZ")

    ext_exe = tmp_path / "ext" / "claude.exe"
    ext_exe.parent.mkdir(parents=True, exist_ok=True)
    ext_exe.write_bytes(b"MZ")

    system = _FakeSystem(tmp_path / "home")
    fw = _FakeFirewall()
    disc = _FakeDiscovery(claude_exe if claude_installed else None, ext_exe)
    pkgs = _FakePackages(disc, claude_exe)
    launchers = _FakeLaunchers(tmp_path / "wrapper.cmd")
    services = _FakeServices()
    notifier = _FakeNotifier()

    bundle = PlatformBundle(
        name="windows",
        system=system,
        firewall=fw,
        discovery=disc,
        packages=pkgs,
        launchers=launchers,
        services=services,
        notifier=notifier,
    )

    def _spawner(cmd: list[str], env: dict[str, str]) -> int:
        if spawner_capture is not None:
            spawner_capture.append((cmd, env))
        return 0

    orch = ShieldOrchestrator(
        bundle,
        ConfigManager(tmp_path / "config.json"),
        geo_checker=_make_geo(country),
        port_checker=lambda _h, _p: proxy_open,
        process_scanner=lambda _cfg: [],
        process_killer=lambda pid: [pid],
        process_spawner=_spawner,
    )
    return (orch, fw, pkgs, launchers, notifier)


def test_vscode_only_install_does_not_touch_claude_desktop(tmp_path: Path) -> None:
    orch, fw, pkgs, launchers, _ = _build_orchestrator(tmp_path, claude_installed=False)
    cfg = ShieldConfig(targets=TargetsConfig(claude_desktop=False, vscode_claude_code=True))

    report = orch.install_or_configure(cfg)
    assert report.success is True
    assert fw.active is True
    assert launchers.desktop_patched is False
    assert launchers.wrapper_installed is True
    assert pkgs.actions == []


def test_install_auto_installs_missing_claude_through_proxy(tmp_path: Path) -> None:
    orch, fw, pkgs, launchers, _ = _build_orchestrator(tmp_path, claude_installed=False)
    cfg = ShieldConfig(targets=TargetsConfig(claude_desktop=True, vscode_claude_code=True))

    report = orch.install_or_configure(cfg, install_missing_claude=True)
    assert report.success is True
    assert pkgs.actions == ["install_claude"]
    assert launchers.desktop_patched is True
    assert fw.active is True


def test_safe_update_blocks_when_exit_country_is_disallowed(tmp_path: Path) -> None:
    orch, _, pkgs, _, _ = _build_orchestrator(tmp_path, country="RU")
    report = orch.safe_update_apps(update_claude=True)

    assert report.success is False
    assert "blocked_countries" in report.summary
    assert pkgs.actions == []


def test_toggle_health_check_and_factory_uninstall(tmp_path: Path) -> None:
    orch, fw, _, launchers, _ = _build_orchestrator(tmp_path)
    orch.install_or_configure(ShieldConfig())

    health = orch.run_health_check()
    assert health.overall_ok is True

    # Pause
    assert orch.toggle_protection() is False
    assert fw.active is False

    # Resume
    assert orch.toggle_protection() is True
    assert fw.active is True

    # Full factory uninstall
    un = orch.uninstall()
    assert un.success is True
    assert fw.active is False
    assert launchers.desktop_patched is False
    assert not orch.config_manager.exists()


def test_preflight_desktop_launch_blocks_on_bad_geo_and_launches_on_good_geo(
    tmp_path: Path,
) -> None:
    spawned: list[tuple[list[str], dict[str, str]]] = []
    orch_bad, _, _, _, notifier_bad = _build_orchestrator(
        tmp_path / "bad",
        country="RU",
        spawner_capture=spawned,
    )
    assert orch_bad.launch_claude_desktop_protected() == 1
    assert spawned == []
    assert len(notifier_bad.errors) == 1

    orch_ok, _, _, _, _ = _build_orchestrator(
        tmp_path / "ok",
        country="GB",
        spawner_capture=spawned,
    )
    assert orch_ok.launch_claude_desktop_protected(["--extra"]) == 0
    assert len(spawned) == 1
    cmd, env = spawned[0]
    assert "--proxy-server=http://127.0.0.1:10809" in cmd
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in cmd
    assert "--extra" in cmd
    assert env["TZ"] == "Europe/London"
