"""Unit tests for proxy port probing and client auto-detection."""

from __future__ import annotations

from typing import TYPE_CHECKING

from proxy_leash.core.models import ProxyDetectionResult, ProxyProtocol
from proxy_leash.core.proxy import (
    HappProxyProvider,
    ProxyRegistry,
    StandardProxyProvider,
    V2RayProxyProvider,
)

if TYPE_CHECKING:
    import pytest


class _CustomClashProvider(StandardProxyProvider):
    name = "clash"
    process_names = ("clash", "clash.exe")
    candidate_endpoints = ((ProxyProtocol.HTTP, "127.0.0.1", 7890),)


def test_happ_prefers_auth_free_http_10809_over_auth_socks_10808(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "proxy_leash.core.proxy.is_port_open",
        lambda host, port, timeout=0.15: host == "127.0.0.1" and port in {10808, 10809},
    )
    monkeypatch.setattr(
        "proxy_leash.core.proxy.probe_socks5_requires_auth",
        lambda host, port, timeout=0.25: port == 10808,
    )

    registry = ProxyRegistry([HappProxyProvider(), V2RayProxyProvider()])
    best = registry.detect_best(running_names={"happ.exe"})

    assert best is not None
    assert best.client == "happ"
    assert best.protocol is ProxyProtocol.HTTP
    assert best.port == 10809
    assert best.requires_auth is False
    assert best.process_running is True


def test_v2ray_detected_when_v2rayn_process_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "proxy_leash.core.proxy.is_port_open",
        lambda host, port, timeout=0.15: port == 10809,
    )

    registry = ProxyRegistry([HappProxyProvider(), V2RayProxyProvider()])
    best = registry.detect_best(running_names={"v2rayn.exe"})

    assert best is not None
    assert best.client == "v2ray"
    assert best.port == 10809
    assert best.process_running is True


def test_v2raya_linux_port_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "proxy_leash.core.proxy.is_port_open",
        lambda host, port, timeout=0.15: port == 20171,
    )

    registry = ProxyRegistry([HappProxyProvider(), V2RayProxyProvider()])
    best = registry.detect_best(running_names={"v2raya"})

    assert best is not None
    assert best.client == "v2ray"
    assert best.protocol is ProxyProtocol.HTTP
    assert best.port == 20171


def test_registry_supports_custom_provider_extension(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "proxy_leash.core.proxy.is_port_open",
        lambda host, port, timeout=0.15: port == 7890,
    )

    registry = ProxyRegistry([HappProxyProvider(), V2RayProxyProvider()])
    registry.register(_CustomClashProvider())
    best = registry.detect_best(running_names={"clash"})

    assert best == ProxyDetectionResult(
        client="clash",
        protocol=ProxyProtocol.HTTP,
        host="127.0.0.1",
        port=7890,
        requires_auth=False,
        process_running=True,
    )


def test_detect_best_returns_none_when_no_ports_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "proxy_leash.core.proxy.is_port_open",
        lambda host, port, timeout=0.15: False,
    )
    registry = ProxyRegistry()
    assert registry.detect_best(running_names=set()) is None
