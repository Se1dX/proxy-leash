"""Linux kernel kill-switch via proxyonly group and iptables/ip6tables."""

from __future__ import annotations

import ipaddress
import logging
import shutil
import subprocess
import sys
from typing import TYPE_CHECKING

from proxy_leash.constants import LINUX_IPTABLES_CHAIN, LINUX_PROXY_GROUP
from proxy_leash.core.interfaces import FirewallDriver
from proxy_leash.core.models import CheckResult

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

    from proxy_leash.core.models import ProxyConfig, ShieldConfig
    from proxy_leash.platforms.linux.system import LinuxSystemContext

    CommandRunner = Callable[[list[str]], subprocess.CompletedProcess[str]]

logger = logging.getLogger("proxy_leash.linux.firewall")

LOCAL_BLOCKED_DNS_PORTS: tuple[int, ...] = (53, 5353, 5355)


def _default_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
    )


def _classify_proxy_ip(host: str) -> tuple[bool, int | None]:
    """Return (is_loopback, ip_version_or_none) for a configured proxy host."""
    if host.lower() == "localhost":
        return (True, None)
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return (False, None)
    return (addr.is_loopback, addr.version)


def build_ipv4_rule_commands(
    iptables_bin: str,
    proxy: ProxyConfig,
    *,
    chain: str = LINUX_IPTABLES_CHAIN,
    group: str = LINUX_PROXY_GROUP,
) -> list[list[str]]:
    """Build deterministic IPv4 iptables rules blocking direct traffic and local DNS."""
    is_loopback, ip_ver = _classify_proxy_ip(proxy.host)
    cmds: list[list[str]] = []

    # Block local DNS resolvers (e.g. systemd-resolved 127.0.0.53:53), mDNS, LLMNR
    for port in LOCAL_BLOCKED_DNS_PORTS:
        cmds.append(
            [
                iptables_bin,
                "-A",
                chain,
                "-o",
                "lo",
                "-p",
                "udp",
                "--dport",
                str(port),
                "-j",
                "REJECT",
                "--reject-with",
                "icmp-port-unreachable",
            ]
        )
        cmds.append(
            [
                iptables_bin,
                "-A",
                chain,
                "-o",
                "lo",
                "-p",
                "tcp",
                "--dport",
                str(port),
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]
        )

    # Allow non-DNS loopback for local proxy, OAuth callbacks, X11, and local MCP
    cmds.append([iptables_bin, "-A", chain, "-o", "lo", "-j", "ACCEPT"])

    # If proxy is hosted on a non-loopback IPv4 LAN address, permit strictly that endpoint
    if not is_loopback and ip_ver == 4:
        cmds.append(
            [
                iptables_bin,
                "-A",
                chain,
                "-d",
                proxy.host,
                "-p",
                "tcp",
                "--dport",
                str(proxy.port),
                "-j",
                "ACCEPT",
            ]
        )
        cmds.append(
            [
                iptables_bin,
                "-A",
                chain,
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ]
        )

    # Fail-closed reject for all remaining outbound IPv4 packets
    cmds.append(
        [
            iptables_bin,
            "-A",
            chain,
            "-j",
            "REJECT",
            "--reject-with",
            "icmp-net-prohibited",
        ]
    )

    # Attach dedicated chain to OUTPUT for processes running under group proxyonly
    cmds.append(
        [
            iptables_bin,
            "-I",
            "OUTPUT",
            "1",
            "-m",
            "owner",
            "--gid-owner",
            group,
            "-j",
            chain,
        ]
    )
    return cmds


def build_ipv6_rule_commands(
    ip6tables_bin: str,
    proxy: ProxyConfig,
    *,
    chain: str = LINUX_IPTABLES_CHAIN,
    group: str = LINUX_PROXY_GROUP,
) -> list[list[str]]:
    """Build deterministic IPv6 ip6tables rules blocking external IPv6 and local DNS."""
    is_loopback, ip_ver = _classify_proxy_ip(proxy.host)
    cmds: list[list[str]] = []

    for port in LOCAL_BLOCKED_DNS_PORTS:
        cmds.append(
            [
                ip6tables_bin,
                "-A",
                chain,
                "-o",
                "lo",
                "-p",
                "udp",
                "--dport",
                str(port),
                "-j",
                "REJECT",
                "--reject-with",
                "icmp6-port-unreachable",
            ]
        )
        cmds.append(
            [
                ip6tables_bin,
                "-A",
                chain,
                "-o",
                "lo",
                "-p",
                "tcp",
                "--dport",
                str(port),
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]
        )

    cmds.append([ip6tables_bin, "-A", chain, "-o", "lo", "-j", "ACCEPT"])

    if not is_loopback and ip_ver == 6:
        cmds.append(
            [
                ip6tables_bin,
                "-A",
                chain,
                "-d",
                proxy.host,
                "-p",
                "tcp",
                "--dport",
                str(proxy.port),
                "-j",
                "ACCEPT",
            ]
        )
        cmds.append(
            [
                ip6tables_bin,
                "-A",
                chain,
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ]
        )

    cmds.append(
        [
            ip6tables_bin,
            "-A",
            chain,
            "-j",
            "REJECT",
            "--reject-with",
            "icmp6-adm-prohibited",
        ]
    )

    cmds.append(
        [
            ip6tables_bin,
            "-I",
            "OUTPUT",
            "1",
            "-m",
            "owner",
            "--gid-owner",
            group,
            "-j",
            chain,
        ]
    )
    return cmds


class LinuxFirewallDriver(FirewallDriver):
    """Applies kernel-level OUTPUT filtering using proxyonly GID + iptables/ip6tables."""

    def __init__(
        self,
        system: LinuxSystemContext,
        *,
        runner: CommandRunner | None = None,
        iptables_bin: str | None = None,
        ip6tables_bin: str | None = None,
    ) -> None:
        self.system = system
        self._runner = runner if runner is not None else _default_runner
        self._iptables_bin = iptables_bin
        self._ip6tables_bin = ip6tables_bin

    def _resolve_tool(self, configured: str | None, name: str) -> str:
        if configured is not None:
            return configured
        found = shutil.which(name)
        if not found:
            raise RuntimeError(f"Required Linux system tool not found: {name}")
        return found

    def ensure_proxy_group(self) -> None:
        """Create group proxyonly, add target user, and clear group password for sg."""
        groupadd = self._resolve_tool(None, "groupadd")
        usermod = self._resolve_tool(None, "usermod")
        gpasswd = shutil.which("gpasswd")

        res = self._runner([groupadd, "-f", LINUX_PROXY_GROUP])
        if res.returncode != 0:
            raise RuntimeError(f"Failed to create group {LINUX_PROXY_GROUP}: {res.stderr.strip()}")

        user = self.system.get_target_user_info()
        if user.username and user.username != "root":
            add_res = self._runner([usermod, "-aG", LINUX_PROXY_GROUP, user.username])
            if add_res.returncode != 0:
                raise RuntimeError(
                    f"Failed to add {user.username} to {LINUX_PROXY_GROUP}: "
                    f"{add_res.stderr.strip()}"
                )

        if gpasswd:
            self._runner([gpasswd, "-r", LINUX_PROXY_GROUP])

    def _detach_and_delete_chain(self, binary: str) -> None:
        jump_args = [
            "OUTPUT",
            "-m",
            "owner",
            "--gid-owner",
            LINUX_PROXY_GROUP,
            "-j",
            LINUX_IPTABLES_CHAIN,
        ]
        # Remove all duplicate jump references if any exist
        while self._runner([binary, "-C", *jump_args]).returncode == 0:
            self._runner([binary, "-D", *jump_args])
        self._runner([binary, "-F", LINUX_IPTABLES_CHAIN])
        self._runner([binary, "-X", LINUX_IPTABLES_CHAIN])

    def _apply_for_binary(self, binary: str, rules: list[list[str]]) -> None:
        self._detach_and_delete_chain(binary)
        create_res = self._runner([binary, "-N", LINUX_IPTABLES_CHAIN])
        if create_res.returncode != 0:
            raise RuntimeError(
                f"Failed to create chain {LINUX_IPTABLES_CHAIN} via {binary}: "
                f"{create_res.stderr.strip()}"
            )

        for cmd in rules:
            res = self._runner(cmd)
            if res.returncode != 0:
                raise RuntimeError(
                    f"Firewall command failed ({' '.join(cmd)}): {res.stderr.strip()}"
                )

    def apply(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        """Apply IPv4 and IPv6 kill-switch rules for group proxyonly."""
        _ = target_executables
        self.ensure_proxy_group()

        ipt = self._resolve_tool(self._iptables_bin, "iptables")
        ip6t = self._resolve_tool(self._ip6tables_bin, "ip6tables")

        self._apply_for_binary(ipt, build_ipv4_rule_commands(ipt, config.proxy))
        self._apply_for_binary(ip6t, build_ipv6_rule_commands(ip6t, config.proxy))
        logger.info("Applied Linux kernel kill-switch rules on chain %s", LINUX_IPTABLES_CHAIN)

    def remove(self) -> None:
        """Remove all Proxy Leash iptables and ip6tables rules cleanly."""
        ipt = self._iptables_bin or shutil.which("iptables")
        ip6t = self._ip6tables_bin or shutil.which("ip6tables")
        if ipt:
            self._detach_and_delete_chain(ipt)
        if ip6t:
            self._detach_and_delete_chain(ip6t)
        logger.info("Removed Linux firewall chain %s", LINUX_IPTABLES_CHAIN)

    def pause(self) -> None:
        """Suspend firewall enforcement by detaching OUTPUT jump rules."""
        self.remove()

    def resume(self, config: ShieldConfig, target_executables: Sequence[Path]) -> None:
        """Re-apply firewall rules after a temporary pause."""
        self.apply(config, target_executables)

    def is_active(self) -> bool:
        """Return True if both IPv4 and IPv6 OUTPUT jump rules are active."""
        ipt = self._iptables_bin or shutil.which("iptables")
        ip6t = self._ip6tables_bin or shutil.which("ip6tables")
        if not ipt or not ip6t:
            return False

        jump_args = [
            "-C",
            "OUTPUT",
            "-m",
            "owner",
            "--gid-owner",
            LINUX_PROXY_GROUP,
            "-j",
            LINUX_IPTABLES_CHAIN,
        ]
        v4_ok = self._runner([ipt, *jump_args]).returncode == 0
        v6_ok = self._runner([ip6t, *jump_args]).returncode == 0
        return v4_ok and v6_ok

    def verify_leak_protection(self, config: ShieldConfig) -> list[CheckResult]:
        """Run rule verification and live leak tests inside group proxyonly."""
        _ = config
        checks: list[CheckResult] = [
            CheckResult(
                name="linux_firewall_chains",
                passed=self.is_active(),
                detail=(
                    f"iptables/ip6tables chain {LINUX_IPTABLES_CHAIN} active for "
                    f"gid={LINUX_PROXY_GROUP}"
                    if self.is_active()
                    else f"Chain {LINUX_IPTABLES_CHAIN} is not active"
                ),
            )
        ]

        sg_bin = shutil.which("sg")
        if not sg_bin:
            checks.append(
                CheckResult(
                    name="linux_live_leak_test",
                    passed=False,
                    detail="sg binary not found; cannot execute live proxyonly leak test",
                )
            )
            return checks

        # 1. Live direct internet leak test (must fail inside proxyonly)
        tcp_probe = (
            "import socket, sys; "
            "s = socket.socket(); s.settimeout(2.0); "
            "rc = 1 if s.connect_ex(('1.1.1.1', 443)) == 0 else 0; "
            "s.close(); sys.exit(rc)"
        )
        tcp_res = self._runner(
            [sg_bin, LINUX_PROXY_GROUP, "-c", f"{sys.executable} -c {tcp_probe!r}"]
        )
        checks.append(
            CheckResult(
                name="linux_direct_internet_blocked",
                passed=tcp_res.returncode == 0,
                detail=(
                    "Direct TCP 1.1.1.1:443 rejected under proxyonly"
                    if tcp_res.returncode == 0
                    else "WARNING: Direct TCP 1.1.1.1:443 succeeded under proxyonly!"
                ),
            )
        )

        # 2. Live local DNS leak test against 127.0.0.53:53 (TCP connect must be rejected)
        dns_probe = (
            "import socket, sys; "
            "s = socket.socket(); s.settimeout(2.0); "
            "rc = 1 if s.connect_ex(('127.0.0.53', 53)) == 0 else 0; "
            "s.close(); sys.exit(rc)"
        )
        dns_res = self._runner(
            [sg_bin, LINUX_PROXY_GROUP, "-c", f"{sys.executable} -c {dns_probe!r}"]
        )
        checks.append(
            CheckResult(
                name="linux_local_dns_blocked",
                passed=dns_res.returncode == 0,
                detail=(
                    "Local DNS 127.0.0.53:53 blocked under proxyonly"
                    if dns_res.returncode == 0
                    else "WARNING: Local DNS 127.0.0.53:53 reachable under proxyonly!"
                ),
            )
        )
        return checks
