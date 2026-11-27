"""Cascade Geo-IP resolution through proxy and Geo-Fencing policy evaluation."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING

import httpx

from proxy_leash.constants import (
    COUNTRY_TIMEZONE_MAP,
    DEFAULT_GEOIP_ENDPOINTS,
    GEO_PRESET_BUNDLE,
)
from proxy_leash.core.config import ConfigError, normalize_country_codes
from proxy_leash.core.models import GeoDecision, GeoIPResult

if TYPE_CHECKING:
    from collections.abc import Sequence

    from proxy_leash.core.models import GeoFencingConfig, ProxyConfig

logger = logging.getLogger("proxy_leash.geoip")


def resolve_timezone(country_code: str, *, fallback: str = "Europe/London") -> str:
    """Map an ISO-3166-1 alpha-2 country code to an IANA timezone."""
    return COUNTRY_TIMEZONE_MAP.get(country_code.strip().upper(), fallback)


def parse_geo_policy_input(raw: str) -> tuple[str, list[str]]:
    """Parse user Geo-Fencing selection into (policy, allowed_countries).

    Supports:
      - ``ANY`` -> ("ANY", [])
      - ``BUNDLE`` -> ("CUSTOM", list(GEO_PRESET_BUNDLE))
      - Single country (``GB``) -> ("GB", ["GB"])
      - Comma-separated list (``GB, DE, NL``) -> ("CUSTOM", ["GB", "DE", "NL"])
    """
    cleaned = raw.strip().upper()
    if not cleaned:
        raise ConfigError("Geo-Fencing policy input must not be empty")
    if cleaned == "ANY":
        return ("ANY", [])
    if cleaned == "BUNDLE":
        return ("CUSTOM", list(GEO_PRESET_BUNDLE))

    parts = [part.strip() for part in cleaned.split(",") if part.strip()]
    codes = normalize_country_codes(parts, field_name="geo_fencing.allowed_countries")
    if not codes:
        raise ConfigError("At least one ISO country code must be specified")
    policy = codes[0] if len(codes) == 1 else "CUSTOM"
    return (policy, codes)


def parse_geoip_response(provider_url: str, body: str) -> GeoIPResult | None:
    """Parse Cloudflare trace or JSON Geo-IP response payloads."""
    stripped = body.strip()
    if not stripped:
        return None

    ip: str | None = None
    country: str | None = None

    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            return None
        if isinstance(payload, dict):
            raw_ip = payload.get("ip")
            raw_country = payload.get("country") or payload.get("country_code")
            if isinstance(raw_ip, str):
                ip = raw_ip.strip()
            if isinstance(raw_country, str):
                country = raw_country.strip().upper()
    else:
        fields: dict[str, str] = {}
        for line in stripped.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key.strip().lower()] = value.strip()
        ip = fields.get("ip")
        raw_loc = fields.get("loc")
        country = raw_loc.upper() if raw_loc else None

    if not ip or not country or len(country) != 2 or not country.isascii() or not country.isalpha():
        return None

    return GeoIPResult(
        ip=ip,
        country_code=country,
        provider=provider_url,
        timezone=COUNTRY_TIMEZONE_MAP.get(country),
    )


def evaluate_geo_policy(
    geo: GeoIPResult | None,
    policy_cfg: GeoFencingConfig,
) -> GeoDecision:
    """Evaluate Geo-IP lookup against Geo-Fencing policy (fail-closed)."""
    if geo is None:
        return GeoDecision(
            allowed=False,
            reason="All Geo-IP providers failed through the configured proxy",
            geo=None,
        )

    country = geo.country_code.upper()
    blocked = {code.upper() for code in policy_cfg.blocked_countries}
    if country in blocked:
        return GeoDecision(
            allowed=False,
            reason=f"Exit country {country} is in blocked_countries",
            geo=geo,
        )

    if policy_cfg.policy.upper() == "ANY":
        return GeoDecision(
            allowed=True,
            reason=f"Exit country {country} is permitted under ANY policy",
            geo=geo,
        )

    allowed = {code.upper() for code in policy_cfg.allowed_countries}
    if country in allowed:
        return GeoDecision(
            allowed=True,
            reason=f"Exit country {country} matches allowed policy",
            geo=geo,
        )

    allowed_display = ", ".join(sorted(allowed))
    return GeoDecision(
        allowed=False,
        reason=f"Exit country {country} is outside allowed regions ({allowed_display})",
        geo=geo,
    )


class GeoIPChecker:
    """Performs cascade Geo-IP lookups strictly routed through the proxy."""

    def __init__(
        self,
        *,
        endpoints: Sequence[str] | None = None,
        timeout: float = 5.0,
    ) -> None:
        self.endpoints = (
            tuple(endpoints) if endpoints is not None else tuple(DEFAULT_GEOIP_ENDPOINTS)
        )
        self.timeout = timeout

    def lookup(
        self,
        proxy: ProxyConfig,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> GeoIPResult | None:
        """Query Geo-IP endpoints sequentially through the proxy until one succeeds."""
        client_kwargs: dict[str, object] = {
            "trust_env": False,
            "timeout": self.timeout,
            "follow_redirects": False,
            "headers": {"User-Agent": "proxy-leash/0.1"},
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        else:
            client_kwargs["proxy"] = proxy.url

        with httpx.Client(**client_kwargs) as client:  # type: ignore[arg-type]
            for endpoint in self.endpoints:
                try:
                    response = client.get(endpoint)
                except httpx.HTTPError as exc:
                    logger.debug("Geo-IP endpoint %s failed: %s", endpoint, exc)
                    continue

                if response.status_code != 200:
                    logger.debug(
                        "Geo-IP endpoint %s returned HTTP %s",
                        endpoint,
                        response.status_code,
                    )
                    continue

                parsed = parse_geoip_response(endpoint, response.text)
                if parsed is not None:
                    return parsed
                logger.debug("Geo-IP endpoint %s returned unparseable body", endpoint)

        return None

    def check(
        self,
        proxy: ProxyConfig,
        policy_cfg: GeoFencingConfig,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> GeoDecision:
        """Perform a Geo-IP lookup through proxy and evaluate policy."""
        geo = self.lookup(proxy, transport=transport)
        return evaluate_geo_policy(geo, policy_cfg)
