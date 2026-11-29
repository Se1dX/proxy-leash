"""Core domain models and configuration dataclasses."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING

from proxy_leash.constants import (
    DEFAULT_BLOCKED_COUNTRIES,
    DEFAULT_ENFORCE_LOCALE,
    DEFAULT_GEO_POLICY,
    DEFAULT_GEOIP_ENDPOINTS,
    DEFAULT_GEOIP_INTERVAL_SEC,
    DEFAULT_POLL_INTERVAL_MS,
    DEFAULT_PROXY_CLIENT,
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
    SCHEMA_VERSION,
)

if TYPE_CHECKING:
    from pathlib import Path


class ProxyProtocol(StrEnum):
    """Supported outbound proxy protocols."""

    HTTP = "http"
    HTTPS = "https"
    SOCKS5 = "socks5"
    SOCKS5H = "socks5h"


class UnauthorizedAction(StrEnum):
    """Action taken by Watchdog when an unprotected app launch is detected."""

    BLOCK = "block"
    RELAUNCH = "relaunch"


@dataclass(slots=True)
class TargetsConfig:
    """Applications managed by Proxy Leash."""

    claude_desktop: bool = True
    vscode_claude_code: bool = True
    claude_cli: bool = False


@dataclass(slots=True)
class ProxyConfig:
    """Local or remote proxy tunnel endpoint configuration."""

    client: str = DEFAULT_PROXY_CLIENT
    protocol: ProxyProtocol = ProxyProtocol.HTTP
    host: str = DEFAULT_PROXY_HOST
    port: int = DEFAULT_PROXY_PORT

    @property
    def url(self) -> str:
        """Return standard proxy URL suitable for httpx and environment variables."""
        return f"{self.protocol.value}://{self.host}:{self.port}"

    @property
    def chromium_proxy_server(self) -> str:
        """Return proxy argument formatted for Chromium/Electron --proxy-server."""
        scheme = "socks5" if self.protocol is ProxyProtocol.SOCKS5H else self.protocol.value
        return f"{scheme}://{self.host}:{self.port}"


@dataclass(slots=True)
class GeoFencingConfig:
    """Exit-region enforcement and environment synchronization policy."""

    policy: str = DEFAULT_GEO_POLICY
    allowed_countries: list[str] = field(default_factory=lambda: [DEFAULT_GEO_POLICY])
    blocked_countries: list[str] = field(default_factory=lambda: list(DEFAULT_BLOCKED_COUNTRIES))
    enforce_timezone: bool = True
    enforce_locale: str = DEFAULT_ENFORCE_LOCALE


@dataclass(slots=True)
class WatchdogConfig:
    """Runtime settings for the 24/7 process and tunnel watchdog."""

    poll_interval_ms: int = DEFAULT_POLL_INTERVAL_MS
    geoip_interval_sec: int = DEFAULT_GEOIP_INTERVAL_SEC
    unauthorized_launch_action: UnauthorizedAction = UnauthorizedAction.BLOCK
    geoip_endpoints: list[str] = field(default_factory=lambda: list(DEFAULT_GEOIP_ENDPOINTS))


@dataclass(slots=True)
class InstalledPathsConfig:
    """Cached discovery paths for target binaries and extension directories."""

    claude_desktop_root: str | None = None
    vscode_ext_dirs: list[str] = field(default_factory=list)
    claude_cli_path: str | None = None


@dataclass(slots=True)
class ShieldConfig:
    """Root persistent configuration stored in config.json."""

    schema_version: int = SCHEMA_VERSION
    enabled: bool = True
    language: str = "auto"
    targets: TargetsConfig = field(default_factory=TargetsConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    geo_fencing: GeoFencingConfig = field(default_factory=GeoFencingConfig)
    watchdog: WatchdogConfig = field(default_factory=WatchdogConfig)
    installed_paths: InstalledPathsConfig = field(default_factory=InstalledPathsConfig)


@dataclass(frozen=True, slots=True)
class GeoIPResult:
    """Exit IP and country metadata retrieved through the proxy tunnel."""

    ip: str
    country_code: str
    provider: str
    timezone: str | None = None


@dataclass(frozen=True, slots=True)
class GeoDecision:
    """Evaluation result of Geo-Fencing policy against a GeoIP lookup."""

    allowed: bool
    reason: str
    geo: GeoIPResult | None = None


@dataclass(frozen=True, slots=True)
class ProxyDetectionResult:
    """Detected local proxy client candidate."""

    client: str
    protocol: ProxyProtocol
    host: str
    port: int
    requires_auth: bool = False
    process_running: bool = False


@dataclass(frozen=True, slots=True)
class DiscoveredApp:
    """Discovery metadata for a target application on the host system."""

    name: str
    installed: bool
    version: str | None = None
    root_path: Path | None = None
    executables: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Single diagnostic check outcome for health reports."""

    name: str
    passed: bool
    detail: str
