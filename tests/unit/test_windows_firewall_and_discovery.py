"""Unit tests for Windows MSIX/Squirrel discovery and netsh advfirewall driver."""

from __future__ import annotations

import subprocess
from pathlib import Path

from proxy_leash.core.models import ProxyConfig, ProxyProtocol, ShieldConfig, TargetsConfig
from proxy_leash.platforms.windows.discovery import (
    WindowsAppDiscovery,
    parse_msix_version,
)
from proxy_leash.platforms.windows.firewall import (
    IPV6_EXTERNAL_RANGES,
    WindowsFirewallDriver,
    build_ipv4_block_remoteip,
    build_netsh_block_commands,
    make_rule_names,
    parse_managed_rule_names,
)
from proxy_leash.platforms.windows.system import WindowsSystemContext


def test_parse_msix_version_extracts_version() -> None:
    assert parse_msix_version("Claude_0.9.3.0_x64__pzs8sxrjxfjjc") == "0.9.3.0"
    assert parse_msix_version("NotClaude_1.0") is None


def test_ipv4_block_range_excludes_loopback_and_optional_lan_proxy() -> None:
    local_proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="127.0.0.1", port=10809)
    assert build_ipv4_block_remoteip(local_proxy) == (
        "1.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255"
    )

    lan_proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="192.168.1.10", port=10809)
    lan_ranges = build_ipv4_block_remoteip(lan_proxy)
    assert "1.0.0.0-126.255.255.255" in lan_ranges
    assert "128.0.0.0-192.168.1.9" in lan_ranges
    assert "192.168.1.11-255.255.255.255" in lan_ranges
    assert "192.168.1.10" not in lan_ranges


def test_netsh_commands_include_ipv4_and_ipv6_blocks() -> None:
    exe = Path(r"C:\Program Files\WindowsApps\Claude_1.0\app\claude.exe")
    cmds = build_netsh_block_commands("netsh.exe", exe, ProxyConfig())
    assert len(cmds) == 2

    v4_cmd = " ".join(cmds[0])
    v6_cmd = " ".join(cmds[1])
    assert "dir=out" in v4_cmd
    assert "action=block" in v4_cmd
    assert "remoteip=1.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255" in v4_cmd
    assert f"remoteip={IPV6_EXTERNAL_RANGES}" in v6_cmd


def test_parse_managed_rule_names_handles_localized_netsh_output() -> None:
    sample = (
        "Имя правила:                        ProxyLeash_Block_claude_1234567890_v4\n"
        "Включено:                           Да\n"
        "Rule Name:                          OtherRule\n"
        "Rule Name:                          ProxyLeash_Block_claude_1234567890_v6\n"
    )
    assert parse_managed_rule_names(sample) == [
        "ProxyLeash_Block_claude_1234567890_v4",
        "ProxyLeash_Block_claude_1234567890_v6",
    ]


def test_windows_discovery_finds_multi_drive_msix_squirrel_and_vscode_ext(tmp_path: Path) -> None:
    # Simulate secondary drive D:\WindowsApps\Claude_...
    drive_d = tmp_path / "DriveD"
    msix_app = drive_d / "WindowsApps" / "Claude_1.2.3.0_x64__abc" / "app"
    msix_app.mkdir(parents=True)
    (msix_app / "claude.exe").write_bytes(b"MZ")
    (msix_app / "cowork-vm-service.exe").write_bytes(b"MZ")

    # Simulate user profile with VS Code extension
    user_home = tmp_path / "UserHome"
    ext_bin = (
        user_home
        / ".vscode"
        / "extensions"
        / "anthropic.claude-code-2.1.0-win32-x64"
        / "resources"
        / "native-binary"
    )
    ext_bin.mkdir(parents=True)
    (ext_bin / "claude.exe").write_bytes(b"MZ")

    system = WindowsSystemContext()
    system.get_target_user_home = lambda: user_home  # type: ignore[method-assign]

    discovery = WindowsAppDiscovery(system, drive_roots=[drive_d], skip_registry=True)
    desktop = discovery.find_claude_desktop()
    assert desktop.installed is True
    assert desktop.version == "1.2.3.0"
    assert len(desktop.executables) == 2

    ext = discovery.find_vscode_claude_extension()
    assert ext.installed is True
    assert len(ext.executables) == 1

    cfg = ShieldConfig(targets=TargetsConfig(claude_desktop=True, vscode_claude_code=True))
    all_exes = discovery.collect_target_executables(cfg)
    assert len(all_exes) == 3


def test_windows_firewall_apply_verify_and_remove(tmp_path: Path) -> None:
    fake_exe = tmp_path / "claude.exe"
    fake_exe.write_bytes(b"MZ")

    active_rules: set[str] = set()

    def _fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if "show" in cmd:
            out = "\n".join(f"Rule Name: {name}" for name in sorted(active_rules))
            return subprocess.CompletedProcess(cmd, 0, out, "")
        if "add" in cmd:
            name_arg = next(arg for arg in cmd if arg.startswith("name="))
            active_rules.add(name_arg.removeprefix("name="))
        elif "delete" in cmd:
            name_arg = next(arg for arg in cmd if arg.startswith("name="))
            active_rules.discard(name_arg.removeprefix("name="))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    system = WindowsSystemContext()
    discovery = WindowsAppDiscovery(system, drive_roots=[], skip_registry=True)
    discovery.collect_target_executables = lambda _cfg: [fake_exe]  # type: ignore[method-assign]

    driver = WindowsFirewallDriver(discovery, runner=_fake_runner, netsh_bin="netsh.exe")
    cfg = ShieldConfig()

    assert driver.is_active() is False
    driver.apply(cfg, [fake_exe])
    assert driver.is_active() is True
    v4_name, v6_name = make_rule_names(fake_exe)
    assert v4_name in active_rules
    assert v6_name in active_rules

    checks = driver.verify_leak_protection(cfg)
    assert len(checks) == 1
    assert checks[0].passed is True

    driver.remove()
    assert driver.is_active() is False


def test_decode_windows_console_bytes_handles_cp866_0x98_without_crashing() -> None:
    from proxy_leash.platforms.windows.encoding import decode_windows_console_bytes

    # Byte 0x98 ('Ш' in cp866) crashes cp1251 decoding if not handled as OEM
    cp866_bytes = "Шлюз / Имя правила: ProxyLeash_Block_test_v4\r\n".encode("cp866")
    assert b"\x98" in cp866_bytes
    decoded = decode_windows_console_bytes(cp866_bytes, prefer_utf8=False)
    assert "ProxyLeash_Block_test_v4" in decoded
