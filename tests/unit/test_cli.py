"""Unit tests for unified CLI parsing and non-interactive command dispatch."""

from __future__ import annotations

from io import StringIO
from typing import TYPE_CHECKING

from rich.console import Console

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
from proxy_leash.core.models import CheckResult, DiscoveredApp, ProxyConfig, ShieldConfig
from proxy_leash.ui.cli import build_parser, run_cli

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path


class _StubSystem(SystemContext):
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


class _StubFirewall(FirewallDriver):
    def __init__(self) -> None:
        self.active = False

    def apply(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        self.active = True

    def remove(self) -> None:
        self.active = False

    def pause(self) -> None:
        self.active = False

    def resume(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        self.active = True

    def is_active(self) -> bool:
        return self.active

    def verify_leak_protection(self, config: ShieldConfig) -> list[CheckResult]:
        return [CheckResult("fw", self.active, "ok")]


class _StubDiscovery(AppDiscovery):
    def find_claude_desktop(self) -> DiscoveredApp:
        return DiscoveredApp("Claude Desktop", installed=False)

    def find_vscode(self) -> DiscoveredApp:
        return DiscoveredApp("vscode", installed=True)

    def find_vscode_claude_extension(self) -> DiscoveredApp:
        return DiscoveredApp("anthropic.claude-code", installed=False)

    def find_claude_cli(self) -> DiscoveredApp:
        return DiscoveredApp("claude-cli", installed=False)

    def collect_target_executables(self, config: ShieldConfig) -> list[Path]:
        return []


class _StubPackages(PackageManager):
    def install_claude_desktop(self, proxy: ProxyConfig) -> None:
        pass

    def update_claude_desktop(self, proxy: ProxyConfig) -> None:
        pass

    def update_vscode(self, proxy: ProxyConfig) -> None:
        pass

    def run_post_update_doctor(self) -> CheckResult:
        return CheckResult("doctor", True, "ok")


class _StubLaunchers(LauncherPatcher):
    def __init__(self, wrapper: Path) -> None:
        self._wrapper = wrapper

    def patch_claude_desktop(self, config: ShieldConfig, app: DiscoveredApp) -> None:
        pass

    def restore_claude_desktop(self) -> None:
        pass

    def install_vscode_wrapper(self, config: ShieldConfig) -> Path:
        return self._wrapper

    def remove_vscode_wrapper(self) -> None:
        pass

    def heal_launchers(self, config: ShieldConfig) -> bool:
        return True


class _StubServices(ServiceManager):
    def install_services(self, config: ShieldConfig) -> None:
        pass

    def uninstall_services(self) -> None:
        pass

    def start_watchdog_detached(self) -> None:
        pass

    def stop_watchdog(self) -> None:
        pass

    def status(self) -> list[CheckResult]:
        return [CheckResult("svc", True, "ok")]


class _StubNotifier(Notifier):
    def notify_error(self, title: str, message: str) -> None:
        pass

    def notify_warning(self, title: str, message: str) -> None:
        pass

    def notify_info(self, title: str, message: str) -> None:
        pass


def _make_bundle(tmp_path: Path) -> tuple[PlatformBundle, _StubFirewall]:
    fw = _StubFirewall()
    bundle = PlatformBundle(
        name="linux",
        system=_StubSystem(tmp_path / "home"),
        firewall=fw,
        discovery=_StubDiscovery(),
        packages=_StubPackages(),
        launchers=_StubLaunchers(tmp_path / "wrapper.sh"),
        services=_StubServices(),
        notifier=_StubNotifier(),
    )
    return (bundle, fw)


def test_parser_recognizes_all_public_and_internal_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["--install", "--targets", "vscode", "--proxy", "http://127.0.0.1:10809", "--geo", "BUNDLE"]
    )
    assert args.install is True
    assert args.targets == "vscode"
    assert args.geo == "BUNDLE"

    launch_args = parser.parse_args(["--internal-launch-desktop", "--foo", "bar"])
    assert launch_args.internal_launch_desktop == ["--foo", "bar"]


def test_cli_install_toggle_internal_apply_and_uninstall(tmp_path: Path) -> None:
    bundle, fw = _make_bundle(tmp_path)
    cfg_path = tmp_path / "config.json"
    buf = StringIO()
    console = Console(file=buf, force_terminal=False)

    rc = run_cli(
        [
            "--config",
            str(cfg_path),
            "--install",
            "--targets",
            "vscode",
            "--proxy",
            "http://127.0.0.1:10809",
            "--geo",
            "GB,DE",
        ],
        platform_bundle=bundle,
        console=console,
    )
    assert rc == 0
    assert fw.active is True
    assert cfg_path.is_file()

    # Toggle -> pause
    assert (
        run_cli(["--config", str(cfg_path), "--toggle"], platform_bundle=bundle, console=console)
        == 0
    )
    assert fw.active is False

    # Toggle -> resume
    assert (
        run_cli(["--config", str(cfg_path), "--toggle"], platform_bundle=bundle, console=console)
        == 0
    )
    assert fw.active is True

    # Internal firewall apply & heal
    assert (
        run_cli(
            ["--config", str(cfg_path), "--internal-apply-firewall"],
            platform_bundle=bundle,
            console=console,
        )
        == 0
    )
    assert (
        run_cli(
            ["--config", str(cfg_path), "--internal-heal"],
            platform_bundle=bundle,
            console=console,
        )
        == 0
    )

    # Full factory uninstall
    assert (
        run_cli(["--config", str(cfg_path), "--uninstall"], platform_bundle=bundle, console=console)
        == 0
    )
    assert fw.active is False
    assert not cfg_path.exists()
