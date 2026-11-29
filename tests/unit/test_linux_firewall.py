"""Unit tests for Linux iptables/ip6tables rule generation and firewall driver."""

from __future__ import annotations

import subprocess

from proxy_leash.constants import LINUX_IPTABLES_CHAIN, LINUX_PROXY_GROUP
from proxy_leash.core.models import ProxyConfig, ProxyProtocol, ShieldConfig
from proxy_leash.platforms.linux.firewall import (
    LinuxFirewallDriver,
    build_ipv4_rule_commands,
    build_ipv6_rule_commands,
)
from proxy_leash.platforms.linux.system import LinuxSystemContext


def test_ipv4_rules_block_local_dns_allow_loopback_and_reject_external() -> None:
    proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="127.0.0.1", port=10809)
    cmds = build_ipv4_rule_commands("/usr/sbin/iptables", proxy)
    rendered = [" ".join(cmd) for cmd in cmds]

    # Local DNS UDP and TCP port 53 MUST be rejected BEFORE allowing general lo
    udp53_idx = next(
        i for i, line in enumerate(rendered) if "-o lo -p udp --dport 53 -j REJECT" in line
    )
    tcp53_idx = next(
        i for i, line in enumerate(rendered) if "-o lo -p tcp --dport 53 -j REJECT" in line
    )
    lo_accept_idx = next(i for i, line in enumerate(rendered) if line.endswith("-o lo -j ACCEPT"))
    final_reject_idx = next(
        i for i, line in enumerate(rendered) if f"-A {LINUX_IPTABLES_CHAIN} -j REJECT" in line
    )

    assert udp53_idx < lo_accept_idx
    assert tcp53_idx < lo_accept_idx
    assert lo_accept_idx < final_reject_idx
    assert any(
        f"-I OUTPUT 1 -m owner --gid-owner {LINUX_PROXY_GROUP} -j {LINUX_IPTABLES_CHAIN}" in line
        for line in rendered
    )


def test_ipv4_rules_allow_explicit_lan_proxy_when_non_loopback() -> None:
    proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="192.168.10.5", port=10809)
    cmds = build_ipv4_rule_commands("/usr/sbin/iptables", proxy)
    rendered = [" ".join(cmd) for cmd in cmds]

    assert any("-d 192.168.10.5 -p tcp --dport 10809 -j ACCEPT" in line for line in rendered)


def test_ipv6_rules_block_local_dns_and_all_external_ipv6() -> None:
    proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="127.0.0.1", port=10809)
    cmds = build_ipv6_rule_commands("/usr/sbin/ip6tables", proxy)
    rendered = [" ".join(cmd) for cmd in cmds]

    assert any("-o lo -p udp --dport 53 -j REJECT" in line for line in rendered)
    assert any("-o lo -p tcp --dport 53 -j REJECT" in line for line in rendered)
    assert any("icmp6-adm-prohibited" in line for line in rendered)


def test_linux_firewall_driver_apply_status_and_remove() -> None:
    executed: list[list[str]] = []
    active_jumps: set[str] = set()

    def _fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        executed.append(cmd)
        binary = cmd[0]
        if "-C" in cmd:
            rc = 0 if binary in active_jumps else 1
            return subprocess.CompletedProcess(cmd, rc, "", "")
        if "-I" in cmd:
            active_jumps.add(binary)
        elif "-D" in cmd:
            active_jumps.discard(binary)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    system = LinuxSystemContext()
    driver = LinuxFirewallDriver(
        system,
        runner=_fake_runner,
        iptables_bin="/usr/sbin/iptables",
        ip6tables_bin="/usr/sbin/ip6tables",
    )
    # Bypass system groupadd/usermod binary lookup during cross-platform unit test
    driver.ensure_proxy_group = lambda: None  # type: ignore[method-assign]

    assert driver.is_active() is False
    driver.apply(ShieldConfig(), [])
    assert driver.is_active() is True

    driver.pause()
    assert driver.is_active() is False

    driver.resume(ShieldConfig(), [])
    assert driver.is_active() is True

    driver.remove()
    assert driver.is_active() is False
