"""Windows Filtering Platform (netsh advfirewall) outbound kill-switch driver."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import shutil
import subprocess
from typing import TYPE_CHECKING

from proxy_leash.constants import WINDOWS_FIREWALL_PREFIX
from proxy_leash.core.interfaces import FirewallDriver
from proxy_leash.core.models import CheckResult

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

    from proxy_leash.core.models import ProxyConfig, ShieldConfig
    from proxy_leash.platforms.windows.discovery import WindowsAppDiscovery

    CommandRunner = Callable[[list[str]], subprocess.CompletedProcess[str]]

logger = logging.getLogger("proxy_leash.windows.firewall")

IPV4_NON_LOOPBACK_RANGES: tuple[tuple[str, str], ...] = (
    ("1.0.0.0", "126.255.255.255"),
    ("128.0.0.0", "255.255.255.255"),
)

IPV6_EXTERNAL_RANGES = "2000::/3,fc00::/7,fe80::/10,ff00::/8"


def _default_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        creationflags=flags,
    )


def build_ipv4_block_remoteip(proxy: ProxyConfig) -> str:
    """Build IPv4 remoteip block ranges excluding 127.0.0.0/8 and optional LAN proxy IP.

    In Windows Firewall, Block rules always override Allow rules. Therefore, if the
    configured proxy runs on a non-loopback IPv4 LAN address, that single host IP
    must be carved out of the blocked IPv4 ranges.
    """
    exclude_ip: ipaddress.IPv4Address | None = None
    try:
        parsed = ipaddress.ip_address(proxy.host)
        if isinstance(parsed, ipaddress.IPv4Address) and not parsed.is_loopback:
            exclude_ip = parsed
    except ValueError:
        exclude_ip = None

    segments: list[str] = []
    for start_str, end_str in IPV4_NON_LOOPBACK_RANGES:
        start = ipaddress.IPv4Address(start_str)
        end = ipaddress.IPv4Address(end_str)
        if exclude_ip is None or not (start <= exclude_ip <= end):
            segments.append(f"{start}-{end}")
            continue
        if int(exclude_ip) > int(start):
            left_end = ipaddress.IPv4Address(int(exclude_ip) - 1)
            segments.append(f"{start}-{left_end}")
        if int(exclude_ip) < int(end):
            right_start = ipaddress.IPv4Address(int(exclude_ip) + 1)
            segments.append(f"{right_start}-{end}")
    return ",".join(segments)


def make_rule_names(executable: Path) -> tuple[str, str]:
    """Return deterministic (ipv4_rule_name, ipv6_rule_name) for an executable path."""
    digest = hashlib.sha256(str(executable).lower().encode("utf-8")).hexdigest()[:10]
    safe_stem = "".join(ch if ch.isalnum() else "_" for ch in executable.stem)[:24]
    base = f"{WINDOWS_FIREWALL_PREFIX}Block_{safe_stem}_{digest}"
    return (f"{base}_v4", f"{base}_v6")


def build_netsh_block_commands(
    netsh_bin: str,
    executable: Path,
    proxy: ProxyConfig,
) -> list[list[str]]:
    """Build IPv4 and IPv6 outbound block netsh advfirewall commands for one .exe."""
    v4_name, v6_name = make_rule_names(executable)
    v4_remoteip = build_ipv4_block_remoteip(proxy)
    prog = str(executable)

    return [
        [
            netsh_bin,
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={v4_name}",
            "dir=out",
            "action=block",
            "profile=any",
            "enable=yes",
            f"program={prog}",
            f"remoteip={v4_remoteip}",
            "description=Proxy Leash IPv4 outbound kill-switch",
        ],
        [
            netsh_bin,
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={v6_name}",
            "dir=out",
            "action=block",
            "profile=any",
            "enable=yes",
            f"program={prog}",
            f"remoteip={IPV6_EXTERNAL_RANGES}",
            "description=Proxy Leash IPv6 outbound kill-switch",
        ],
    ]


def parse_managed_rule_names(show_output: str) -> list[str]:
    """Extract all ProxyLeash_* rule names from localized or English netsh show output."""
    names: list[str] = []
    seen: set[str] = set()
    for line in show_output.splitlines():
        if ":" not in line:
            continue
        _, value = line.split(":", 1)
        candidate = value.strip()
        if candidate.startswith(WINDOWS_FIREWALL_PREFIX) and candidate not in seen:
            seen.add(candidate)
            names.append(candidate)
    return names


class WindowsFirewallDriver(FirewallDriver):
    """Applies outbound WFP block rules via netsh advfirewall for all target *.exe."""

    def __init__(
        self,
        discovery: WindowsAppDiscovery,
        *,
        runner: CommandRunner | None = None,
        netsh_bin: str | None = None,
    ) -> None:
        self.discovery = discovery
        self._runner = runner if runner is not None else _default_runner
        self._netsh_bin = netsh_bin

    def _resolve_netsh(self) -> str:
        if self._netsh_bin is not None:
            return self._netsh_bin
        found = shutil.which("netsh")
        if not found:
            raise RuntimeError("netsh.exe not found on this Windows system")
        return found

    def list_managed_rules(self) -> list[str]:
        """Return names of all currently registered ProxyLeash_* firewall rules."""
        netsh = self._resolve_netsh()
        res = self._runner([netsh, "advfirewall", "firewall", "show", "rule", "name=all"])
        if res.returncode != 0:
            return []
        return parse_managed_rule_names(res.stdout)

    def apply(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        """Replace all ProxyLeash_* rules with fresh IPv4 + IPv6 blocks for every *.exe."""
        self.remove()
        netsh = self._resolve_netsh()
        exe_list = [path for path in target_executables if path.suffix.lower() == ".exe"]

        for executable in exe_list:
            for cmd in build_netsh_block_commands(netsh, executable, config.proxy):
                res = self._runner(cmd)
                if res.returncode != 0:
                    raise RuntimeError(
                        f"Failed to add Windows Firewall rule for {executable}: "
                        f"{(res.stderr or res.stdout).strip()}"
                    )
        logger.info(
            "Applied Windows Firewall kill-switch rules for %d executable(s)", len(exe_list)
        )

    def remove(self) -> None:
        """Delete every ProxyLeash_* rule from Windows Firewall."""
        netsh = self._resolve_netsh()
        rules = self.list_managed_rules()
        for rule_name in rules:
            self._runner([netsh, "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"])
        logger.info("Removed %d Windows Firewall Proxy Leash rule(s)", len(rules))

    def pause(self) -> None:
        """Suspend Windows Firewall enforcement by removing managed rules."""
        self.remove()

    def resume(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        """Resume Windows Firewall enforcement for all target executables."""
        self.apply(config, target_executables)

    def is_active(self) -> bool:
        """Return True if at least one ProxyLeash_* firewall rule is active."""
        return bool(self.list_managed_rules())

    def verify_leak_protection(self, config: ShieldConfig) -> list[CheckResult]:
        """Verify active WFP rules cover every currently discovered target executable."""
        active_rules = set(self.list_managed_rules())
        target_exes = self.discovery.collect_target_executables(config)

        if not target_exes:
            return [
                CheckResult(
                    name="windows_firewall_targets",
                    passed=False,
                    detail="No target *.exe binaries discovered to protect",
                )
            ]

        missing: list[str] = []
        for exe in target_exes:
            v4_name, v6_name = make_rule_names(exe)
            if v4_name not in active_rules or v6_name not in active_rules:
                missing.append(exe.name)

        return [
            CheckResult(
                name="windows_firewall_coverage",
                passed=not missing,
                detail=(
                    f"IPv4 + IPv6 outbound block active for all {len(target_exes)} executable(s)"
                    if not missing
                    else f"Missing firewall rules for: {', '.join(missing)}"
                ),
            )
        ]
