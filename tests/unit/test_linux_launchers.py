"""Unit tests for Linux launchers, systemd units, and dnf proxy commands."""

from __future__ import annotations

import subprocess
from pathlib import Path

from proxy_leash.core.models import DiscoveredApp, ProxyConfig, ProxyProtocol, ShieldConfig
from proxy_leash.platforms.linux.launchers import (
    LinuxLauncherPatcher,
    patch_desktop_file_content,
    render_desktop_launcher_script,
    render_vscode_wrapper_script,
)
from proxy_leash.platforms.linux.packages import build_dnf_proxy_command
from proxy_leash.platforms.linux.services import (
    FIREWALL_SERVICE_NAME,
    HEAL_PATH_NAME,
    LinuxServiceManager,
    render_firewall_service_unit,
    render_heal_path_unit,
)
from proxy_leash.platforms.linux.system import LinuxSystemContext


def test_desktop_launcher_script_forwards_kde_session_and_portal_env() -> None:
    script = render_desktop_launcher_script(Path("/usr/bin/proxy-leash"))
    assert "exec sg proxyonly" in script
    assert "GTK_USE_PORTAL=1" in script
    assert 'export DISPLAY="$1"' in script
    assert 'export DBUS_SESSION_BUS_ADDRESS="$3"' in script
    assert 'export XDG_RUNTIME_DIR="$4"' in script
    assert 'export XDG_CURRENT_DESKTOP="$5"' in script
    assert "--internal-launch-desktop" in script
    # Strict Plasma safety: never invoke plasmashell or kbuildsycoca
    assert "plasmashell" not in script
    assert "kbuildsycoca" not in script


def test_vscode_wrapper_script_is_ipc_safe_and_preserves_positional_args() -> None:
    script = render_vscode_wrapper_script(Path("/usr/bin/proxy-leash"))
    assert "--internal-watchdog >/dev/null 2>&1 </dev/null &" in script
    assert 'exec sg proxyonly -c \'exec "$@"\' _ "$@"' in script


def test_patch_restore_and_self_heal_desktop_and_dolphin(tmp_path: Path) -> None:
    desktop_file = tmp_path / "claude-desktop-unofficial.desktop"
    original_desktop = (
        "[Desktop Entry]\n"
        "Name=Claude\n"
        "Exec=/usr/bin/claude-desktop %U\n"
        "TryExec=/usr/bin/claude-desktop\n"
    )
    desktop_file.write_text(original_desktop, encoding="utf-8")

    system = LinuxSystemContext(binary_install_path=tmp_path / "proxy-leash")
    patcher = LinuxLauncherPatcher(
        system,
        wrapper_dir=tmp_path / "wrappers",
        desktop_file=desktop_file,
    )
    cfg = ShieldConfig()
    app = DiscoveredApp(name="claude-desktop-unofficial", installed=True)

    patcher.patch_claude_desktop(cfg, app)
    patched = desktop_file.read_text(encoding="utf-8")
    assert f"Exec={patcher.desktop_launcher_path.as_posix()} %U" in patched
    assert patcher.desktop_launcher_path.is_file()

    # Simulate dnf update overwriting the .desktop file
    desktop_file.write_text(original_desktop, encoding="utf-8")
    assert patcher.heal_launchers(cfg) is True
    assert f"Exec={patcher.desktop_launcher_path.as_posix()} %U" in desktop_file.read_text(
        encoding="utf-8"
    )

    # Full restore recovers original .desktop from .bak
    patcher.restore_claude_desktop()
    assert desktop_file.read_text(encoding="utf-8") == original_desktop
    assert not patcher.desktop_launcher_path.exists()


def test_patch_desktop_file_content_preserves_placeholder() -> None:
    content = "[Desktop Entry]\nExec=/usr/bin/claude-desktop %F\n"
    patched = patch_desktop_file_content(content, Path("/usr/lib/proxy-leash/launch.sh"))
    assert "Exec=/usr/lib/proxy-leash/launch.sh %F" in patched


def test_build_dnf_proxy_command_enforces_setopt_proxy() -> None:
    proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="127.0.0.1", port=10809)
    cmd = build_dnf_proxy_command("/usr/bin/dnf", "upgrade", "claude-desktop-unofficial", proxy)
    assert "--setopt=proxy=http://127.0.0.1:10809" in cmd
    assert "claude-desktop-unofficial" in cmd


def test_systemd_units_rendered_and_installed(tmp_path: Path) -> None:
    fw_unit = render_firewall_service_unit(Path("/usr/bin/proxy-leash"))
    assert "ExecStart=/usr/bin/proxy-leash --internal-apply-firewall" in fw_unit
    assert "firewalld.service" in fw_unit

    heal_unit = render_heal_path_unit(Path("/usr/share/applications/claude.desktop"))
    assert "PathChanged=/usr/share/applications/claude.desktop" in heal_unit

    system = LinuxSystemContext(binary_install_path=tmp_path / "proxy-leash")
    services = LinuxServiceManager(
        system,
        systemd_dir=tmp_path / "systemd",
        desktop_file=tmp_path / "claude.desktop",
        runner=lambda cmd: subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    services.system.get_target_user_home = lambda: tmp_path  # type: ignore[method-assign]

    services.install_services(ShieldConfig())
    assert (tmp_path / "systemd" / FIREWALL_SERVICE_NAME).is_file()
    assert (tmp_path / "systemd" / HEAL_PATH_NAME).is_file()
    assert services.autostart_path.is_file()

    services.uninstall_services()
    assert not (tmp_path / "systemd" / FIREWALL_SERVICE_NAME).exists()
    assert not (tmp_path / "systemd" / HEAL_PATH_NAME).exists()
    assert not services.autostart_path.exists()
