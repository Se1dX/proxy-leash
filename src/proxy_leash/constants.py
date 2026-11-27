"""Application-wide constants, defaults, and platform paths."""

from __future__ import annotations

from pathlib import Path
from typing import Final

APP_NAME: Final[str] = "proxy-leash"
APP_DISPLAY_NAME: Final[str] = "Proxy Leash"
SCHEMA_VERSION: Final[int] = 1

# System paths & identifiers
LINUX_CONFIG_PATH: Final[Path] = Path("/etc/proxy-leash/config.json")
WINDOWS_CONFIG_PATH: Final[Path] = Path(r"C:\ProgramData\ProxyLeash\config.json")
LINUX_BINARY_PATH: Final[Path] = Path("/usr/bin/proxy-leash")
LINUX_WRAPPER_DIR: Final[Path] = Path("/usr/lib/proxy-leash")
LINUX_PROXY_GROUP: Final[str] = "proxyonly"
LINUX_IPTABLES_CHAIN: Final[str] = "PROXY_LEASH_OUT"

WINDOWS_INSTALL_DIR: Final[Path] = Path(r"C:\Program Files\ProxyLeash")
WINDOWS_FIREWALL_PREFIX: Final[str] = "ProxyLeash_"
WINDOWS_MUTEX_NAME: Final[str] = r"Local\ProxyLeashWatchdog"

# Proxy defaults (Happ HTTP port 10809 stays auth-free across subscription updates)
DEFAULT_PROXY_CLIENT: Final[str] = "happ"
DEFAULT_PROXY_PROTOCOL: Final[str] = "http"
DEFAULT_PROXY_HOST: Final[str] = "127.0.0.1"
DEFAULT_PROXY_PORT: Final[int] = 10809

# Geo-Fencing defaults & presets
DEFAULT_GEO_POLICY: Final[str] = "GB"
DEFAULT_BLOCKED_COUNTRIES: Final[tuple[str, ...]] = ("RU", "BY")
GEO_PRESET_BUNDLE: Final[tuple[str, ...]] = (
    "GB",
    "DE",
    "NL",
    "PL",
    "SE",
    "FI",
    "FR",
    "CH",
    "US",
)

DEFAULT_GEOIP_ENDPOINTS: Final[tuple[str, ...]] = (
    "https://1.1.1.1/cdn-cgi/trace",
    "https://cloudflare.com/cdn-cgi/trace",
    "https://api.country.is",
)

COUNTRY_TIMEZONE_MAP: Final[dict[str, str]] = {
    "AT": "Europe/Vienna",
    "BE": "Europe/Brussels",
    "CA": "America/Toronto",
    "CH": "Europe/Zurich",
    "CZ": "Europe/Prague",
    "DE": "Europe/Berlin",
    "DK": "Europe/Copenhagen",
    "EE": "Europe/Tallinn",
    "ES": "Europe/Madrid",
    "FI": "Europe/Helsinki",
    "FR": "Europe/Paris",
    "GB": "Europe/London",
    "IE": "Europe/Dublin",
    "IT": "Europe/Rome",
    "JP": "Asia/Tokyo",
    "LT": "Europe/Vilnius",
    "LV": "Europe/Riga",
    "NL": "Europe/Amsterdam",
    "NO": "Europe/Oslo",
    "PL": "Europe/Warsaw",
    "SE": "Europe/Stockholm",
    "SG": "Asia/Singapore",
    "US": "America/New_York",
}

# Watchdog & environment sync defaults
DEFAULT_POLL_INTERVAL_MS: Final[int] = 250
DEFAULT_GEOIP_INTERVAL_SEC: Final[int] = 20
DEFAULT_ENFORCE_LOCALE: Final[str] = "en-US"
MIN_POLL_INTERVAL_MS: Final[int] = 50
MIN_GEOIP_INTERVAL_SEC: Final[int] = 5

# Package repositories & identifiers
LINUX_CLAUDE_REPO_URL: Final[str] = (
    "https://pkg.claude-desktop-debian.dev/rpm/claude-desktop-unofficial.repo"
)
LINUX_CLAUDE_PACKAGE: Final[str] = "claude-desktop-unofficial"
LINUX_VSCODE_PACKAGE: Final[str] = "code"
LINUX_CLAUDE_DESKTOP_FILE: Final[Path] = Path(
    "/usr/share/applications/claude-desktop-unofficial.desktop"
)
WINDOWS_CLAUDE_WINGET_ID: Final[str] = "Anthropic.Claude"
WINDOWS_VSCODE_WINGET_ID: Final[str] = "Microsoft.VisualStudioCode"
