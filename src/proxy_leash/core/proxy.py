"""Proxy port probing and extensible local proxy client auto-detection."""

from __future__ import annotations

import contextlib
import socket
from abc import ABC, abstractmethod
from typing import ClassVar

import psutil

from proxy_leash.core.models import ProxyDetectionResult, ProxyProtocol


def is_port_open(host: str, port: int, *, timeout: float = 0.15) -> bool:
    """Return True if a TCP listener accepts connections on host:port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_socks5_requires_auth(
    host: str,
    port: int,
    *,
    timeout: float = 0.25,
) -> bool | None:
    """Probe a SOCKS5 listener via RFC 1928 NO-AUTH greeting.

    Returns:
        False: SOCKS5 accepts connections without authentication.
        True: SOCKS5 rejected NO-AUTH (authentication required).
        None: Host/port unreachable or not speaking SOCKS5.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # VER=5, NMETHODS=1, METHOD=0x00 (No authentication required)
            sock.sendall(b"\x05\x01\x00")
            reply = sock.recv(2)
    except OSError:
        return None

    if len(reply) != 2 or reply[0] != 0x05:
        return None
    return reply[1] != 0x00


def get_running_process_names() -> set[str]:
    """Return a lowercase set of currently running process names."""
    names: set[str] = set()
    for proc in psutil.process_iter(attrs=["name"]):
        with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            raw_name = proc.info.get("name")
            if isinstance(raw_name, str) and raw_name:
                names.add(raw_name.lower())
    return names


class ProxyProvider(ABC):
    """Base interface for pluggable proxy client detectors."""

    name: ClassVar[str]
    process_names: ClassVar[tuple[str, ...]]
    candidate_endpoints: ClassVar[tuple[tuple[ProxyProtocol, str, int], ...]]

    def is_process_running(self, running_names: set[str]) -> bool:
        """Return True if any known executable for this client is running."""
        return any(proc_name in running_names for proc_name in self.process_names)

    @abstractmethod
    def detect(
        self,
        running_names: set[str],
        *,
        timeout: float = 0.15,
    ) -> list[ProxyDetectionResult]:
        """Probe candidate ports for this proxy client."""


class StandardProxyProvider(ProxyProvider):
    """Generic detector probing candidate endpoints in priority order."""

    def detect(
        self,
        running_names: set[str],
        *,
        timeout: float = 0.15,
    ) -> list[ProxyDetectionResult]:
        running = self.is_process_running(running_names)
        results: list[ProxyDetectionResult] = []
        for protocol, host, port in self.candidate_endpoints:
            if not is_port_open(host, port, timeout=timeout):
                continue

            requires_auth = False
            if protocol in {ProxyProtocol.SOCKS5, ProxyProtocol.SOCKS5H}:
                auth_probe = probe_socks5_requires_auth(host, port, timeout=max(timeout, 0.25))
                if auth_probe is None:
                    continue
                requires_auth = auth_probe

            results.append(
                ProxyDetectionResult(
                    client=self.name,
                    protocol=protocol,
                    host=host,
                    port=port,
                    requires_auth=requires_auth,
                    process_running=running,
                )
            )
        return results


class HappProxyProvider(StandardProxyProvider):
    """Happ proxy client detector (xray/sing-box core).

    Prefers HTTP port 10809 because Happ keeps it open without authentication
    even when subscription updates enforce credentials on SOCKS5 port 10808.
    """

    name: ClassVar[str] = "happ"
    process_names: ClassVar[tuple[str, ...]] = ("happ", "happ.exe")
    candidate_endpoints: ClassVar[tuple[tuple[ProxyProtocol, str, int], ...]] = (
        (ProxyProtocol.HTTP, "127.0.0.1", 10809),
        (ProxyProtocol.SOCKS5H, "127.0.0.1", 10808),
    )


class V2RayProxyProvider(StandardProxyProvider):
    """v2ray / v2rayN / v2rayA / xray proxy client detector."""

    name: ClassVar[str] = "v2ray"
    process_names: ClassVar[tuple[str, ...]] = (
        "v2rayn",
        "v2rayn.exe",
        "v2raya",
        "v2ray",
        "v2ray.exe",
        "xray",
        "xray.exe",
    )
    candidate_endpoints: ClassVar[tuple[tuple[ProxyProtocol, str, int], ...]] = (
        (ProxyProtocol.HTTP, "127.0.0.1", 10809),
        (ProxyProtocol.HTTP, "127.0.0.1", 10808),
        (ProxyProtocol.HTTP, "127.0.0.1", 20171),
        (ProxyProtocol.HTTP, "127.0.0.1", 20172),
        (ProxyProtocol.SOCKS5H, "127.0.0.1", 10808),
        (ProxyProtocol.SOCKS5H, "127.0.0.1", 20170),
    )


class ProxyRegistry:
    """Registry managing built-in and custom proxy client detectors."""

    def __init__(self, providers: list[ProxyProvider] | None = None) -> None:
        self._providers: list[ProxyProvider] = (
            list(providers)
            if providers is not None
            else [HappProxyProvider(), V2RayProxyProvider()]
        )

    @property
    def providers(self) -> tuple[ProxyProvider, ...]:
        """Return registered providers in priority order."""
        return tuple(self._providers)

    def register(self, provider: ProxyProvider) -> None:
        """Register an additional proxy client detector."""
        self._providers.append(provider)

    def detect_all(
        self,
        *,
        running_names: set[str] | None = None,
        timeout: float = 0.15,
    ) -> list[ProxyDetectionResult]:
        """Detect all reachable local proxy endpoints across registered providers."""
        proc_names = running_names if running_names is not None else get_running_process_names()
        detected: list[ProxyDetectionResult] = []
        seen_keys: set[tuple[str, ProxyProtocol, str, int]] = set()

        for provider in self._providers:
            for item in provider.detect(proc_names, timeout=timeout):
                key = (item.client, item.protocol, item.host, item.port)
                if key not in seen_keys:
                    seen_keys.add(key)
                    detected.append(item)
        return detected

    def detect_best(
        self,
        *,
        running_names: set[str] | None = None,
        timeout: float = 0.15,
    ) -> ProxyDetectionResult | None:
        """Select the highest-priority local proxy endpoint.

        Ranking prefers:
        1. Process actively running (exact client match)
        2. No authentication required
        3. HTTP/HTTPS over SOCKS5
        4. Registration order (Happ -> v2ray -> custom)
        """
        candidates = self.detect_all(running_names=running_names, timeout=timeout)
        if not candidates:
            return None

        def _score(item: ProxyDetectionResult) -> tuple[int, int, int]:
            is_http = 0 if item.protocol in {ProxyProtocol.HTTP, ProxyProtocol.HTTPS} else 1
            return (
                0 if item.process_running else 1,
                0 if not item.requires_auth else 1,
                is_http,
            )

        return min(candidates, key=_score)
