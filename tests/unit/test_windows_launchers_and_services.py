"""Unit tests for Windows launchers, winget commands, Task Scheduler, and platform factory."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from proxy_leash.core.models import ProxyConfig, ProxyProtocol, ShieldConfig
from proxy_leash.platforms.factory import create_platform_bundle
from proxy_leash.platforms.windows.discovery import WindowsAppDiscovery
from proxy_leash.platforms.windows.launchers import (
    DUPLICATE_SHORTCUT_NAMES,
    WindowsLauncherPatcher,
    render_vscode_wrapper_cmd,
)
from proxy_leash.platforms.windows.packages import build_winget_proxy_command
from proxy_leash.platforms.windows.services import (
    HEAL_TASK_NAME,
    WindowsServiceManager,
    build_schtasks_create_command,
)
from proxy_leash.platforms.windows.system import WindowsSystemContext


def test_winget_proxy_command_enforces_proxy_and_silent_flags() -> None:
    proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="127.0.0.1", port=10809)
    cmd = build_winget_proxy_command("winget.exe", "upgrade", "Anthropic.Claude", proxy)

    assert "--id" in cmd
    assert "Anthropic.Claude" in cmd
    assert "--proxy" in cmd
    assert "http://127.0.0.1:10809" in cmd
    assert "--silent" in cmd


def test_render_vscode_wrapper_cmd_preserves_ipc_and_args() -> None:
    content = render_vscode_wrapper_cmd(Path(r"C:\Program Files\ProxyLeash\proxy-leash.exe"))
    assert "@echo off" in content
    assert "--internal-watchdog >nul 2>&1 <nul" in content
    assert "%*\r\n" in content
    assert "exit /b %ERRORLEVEL%" in content


def test_windows_vscode_wrapper_install_and_remove(tmp_path: Path) -> None:
    system = WindowsSystemContext(install_dir=tmp_path / "bin")
    discovery = WindowsAppDiscovery(system, drive_roots=[], skip_registry=True)
    patcher = WindowsLauncherPatcher(
        system,
        discovery,
        wrapper_dir=tmp_path / "wrappers",
        desktop_dir=tmp_path / "Desktop",
    )

    wrapper_path = patcher.install_vscode_wrapper(ShieldConfig())
    assert wrapper_path.is_file()
    assert "--internal-watchdog" in wrapper_path.read_text(encoding="utf-8")

    # Verify duplicate shortcuts are removed cleanly
    desktop = tmp_path / "Desktop"
    desktop.mkdir(parents=True, exist_ok=True)
    dup = desktop / DUPLICATE_SHORTCUT_NAMES[0]
    dup.write_bytes(b"dup")
    patcher._remove_duplicate_shortcuts()
    assert not dup.exists()

    patcher.remove_vscode_wrapper()
    assert not wrapper_path.exists()


def test_schtasks_create_command_and_service_status() -> None:
    cmd = build_schtasks_create_command(
        "schtasks.exe",
        Path(r"C:\Program Files\ProxyLeash\proxy-leash.exe"),
    )
    assert "/SC" in cmd
    assert "ONLOGON" in cmd
    assert "/RL" in cmd
    assert "HIGHEST" in cmd
    assert any("--internal-heal" in part for part in cmd)

    recorded: list[list[str]] = []

    def _runner(args: list[str]) -> subprocess.CompletedProcess[str]:
        recorded.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    system = WindowsSystemContext()
    services = WindowsServiceManager(system, runner=_runner, schtasks_bin="schtasks.exe")
    # Avoid writing real HKCU registry during unit test
    services._set_hkcu_run = lambda _cmd: None  # type: ignore[method-assign]
    services._delete_hkcu_run = lambda: None  # type: ignore[method-assign]
    services._has_hkcu_run = lambda: True  # type: ignore[method-assign]

    services.install_services(ShieldConfig())
    assert any("/Create" in call and HEAL_TASK_NAME in call for call in recorded)

    checks = services.status()
    assert any(c.name == "windows_task_scheduler" and c.passed for c in checks)


def test_platform_factory_creates_linux_windows_and_macos_stub() -> None:
    linux_bundle = create_platform_bundle("linux")
    assert linux_bundle.name == "linux"

    windows_bundle = create_platform_bundle("win32")
    assert windows_bundle.name == "windows"

    with pytest.raises(NotImplementedError, match="macOS"):
        create_platform_bundle("darwin")


def test_windows_package_manager_enables_winget_proxy_setting_before_upgrade() -> None:
    from proxy_leash.platforms.windows.packages import WindowsPackageManager

    calls: list[list[str]] = []

    def _runner(
        args: list[str],
        _env: dict[str, str] | None,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        # Return unsigned winget "no applicable update" code to verify it is treated as success
        rc = 2316632107 if "upgrade" in args else 0
        return subprocess.CompletedProcess(args, rc, "", "")

    system = WindowsSystemContext()
    discovery = WindowsAppDiscovery(system, drive_roots=[], skip_registry=True)
    pm = WindowsPackageManager(discovery, runner=_runner, winget_bin="winget.exe")
    pm.update_claude_desktop(ProxyConfig())

    assert len(calls) == 2
    assert calls[0] == ["winget.exe", "settings", "--enable", "ProxyCommandLineOptions"]
    assert "upgrade" in calls[1]
    assert "--proxy" in calls[1]
