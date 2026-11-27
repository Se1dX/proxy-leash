"""Unit tests for cascade Geo-IP resolution and Geo-Fencing policy."""

from __future__ import annotations

import httpx
import pytest

from proxy_leash.constants import GEO_PRESET_BUNDLE
from proxy_leash.core.config import ConfigError
from proxy_leash.core.geoip import (
    GeoIPChecker,
    evaluate_geo_policy,
    parse_geo_policy_input,
    parse_geoip_response,
    resolve_timezone,
)
from proxy_leash.core.models import GeoFencingConfig, GeoIPResult, ProxyConfig


def test_parse_cloudflare_trace_payload() -> None:
    body = "fl=21f100\nh=1.1.1.1\nip=198.51.100.10\nloc=gb\ntls=TLSv1.3\n"
    result = parse_geoip_response("https://1.1.1.1/cdn-cgi/trace", body)

    assert result is not None
    assert result.ip == "198.51.100.10"
    assert result.country_code == "GB"
    assert result.timezone == "Europe/London"


def test_parse_country_is_json_payload() -> None:
    body = '{"ip":"203.0.113.42","country":"DE"}'
    result = parse_geoip_response("https://api.country.is", body)

    assert result is not None
    assert result.ip == "203.0.113.42"
    assert result.country_code == "DE"
    assert result.timezone == "Europe/Berlin"


def test_parse_invalid_payload_returns_none() -> None:
    assert parse_geoip_response("https://api.country.is", "not valid") is None
    assert parse_geoip_response("https://api.country.is", '{"ip":"1.2.3.4"}') is None


def test_blocked_country_overrides_any_policy() -> None:
    geo = GeoIPResult(ip="198.51.100.1", country_code="RU", provider="test")
    policy = GeoFencingConfig(policy="ANY", allowed_countries=[], blocked_countries=["RU", "BY"])
    decision = evaluate_geo_policy(geo, policy)

    assert decision.allowed is False
    assert "blocked_countries" in decision.reason


def test_any_policy_permits_non_blocked_country() -> None:
    geo = GeoIPResult(ip="198.51.100.2", country_code="NL", provider="test")
    policy = GeoFencingConfig(policy="ANY", allowed_countries=[], blocked_countries=["RU", "BY"])
    decision = evaluate_geo_policy(geo, policy)

    assert decision.allowed is True


def test_strict_policy_blocks_unlisted_country() -> None:
    geo = GeoIPResult(ip="198.51.100.3", country_code="US", provider="test")
    policy = GeoFencingConfig(policy="GB", allowed_countries=["GB"], blocked_countries=["RU", "BY"])
    decision = evaluate_geo_policy(geo, policy)

    assert decision.allowed is False
    assert "outside allowed regions" in decision.reason


def test_cascade_falls_back_to_next_provider_on_failure() -> None:
    calls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(url)
        if "1.1.1.1" in url:
            raise httpx.ConnectTimeout("timeout")
        if "cloudflare.com" in url:
            return httpx.Response(503, text="unavailable")
        return httpx.Response(200, text='{"ip":"203.0.113.7","country":"GB"}')

    checker = GeoIPChecker()
    decision = checker.check(
        ProxyConfig(),
        GeoFencingConfig(policy="GB", allowed_countries=["GB"]),
        transport=httpx.MockTransport(_handler),
    )

    assert len(calls) == 3
    assert decision.allowed is True
    assert decision.geo is not None
    assert decision.geo.country_code == "GB"
    assert decision.geo.ip == "203.0.113.7"


def test_cascade_fails_closed_when_all_providers_fail() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("proxy down", request=request)

    checker = GeoIPChecker()
    decision = checker.check(
        ProxyConfig(),
        GeoFencingConfig(policy="ANY", allowed_countries=[]),
        transport=httpx.MockTransport(_handler),
    )

    assert decision.allowed is False
    assert decision.geo is None


def test_parse_geo_policy_input_variants() -> None:
    assert parse_geo_policy_input("any") == ("ANY", [])
    assert parse_geo_policy_input("gb") == ("GB", ["GB"])
    assert parse_geo_policy_input("bundle") == ("CUSTOM", list(GEO_PRESET_BUNDLE))
    assert parse_geo_policy_input("gb, de, nl") == ("CUSTOM", ["GB", "DE", "NL"])

    with pytest.raises(ConfigError):
        parse_geo_policy_input("")


def test_resolve_timezone_fallback() -> None:
    assert resolve_timezone("GB") == "Europe/London"
    assert resolve_timezone("ZZ", fallback="UTC") == "UTC"
