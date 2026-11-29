"""Configuration loading, strict validation, and atomic persistence."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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
    LINUX_CONFIG_PATH,
    MIN_GEOIP_INTERVAL_SEC,
    MIN_POLL_INTERVAL_MS,
    SCHEMA_VERSION,
    WINDOWS_CONFIG_PATH,
)
from proxy_leash.core.models import (
    GeoFencingConfig,
    InstalledPathsConfig,
    ProxyConfig,
    ProxyProtocol,
    ShieldConfig,
    TargetsConfig,
    UnauthorizedAction,
    WatchdogConfig,
)


class ConfigError(Exception):
    """Raised when configuration cannot be parsed, validated, or persisted."""


def get_default_config_path() -> Path:
    """Return the platform-standard location for config.json."""
    if sys.platform == "win32":
        return WINDOWS_CONFIG_PATH
    return LINUX_CONFIG_PATH


def normalize_country_codes(codes: list[str], *, field_name: str) -> list[str]:
    """Validate and deduplicate ISO-3166-1 alpha-2 country codes."""
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in codes:
        if not isinstance(raw, str):
            raise ConfigError(f"{field_name} entries must be strings")
        code = raw.strip().upper()
        if len(code) != 2 or not code.isascii() or not code.isalpha():
            raise ConfigError(f"Invalid ISO country code in {field_name}: {raw!r}")
        if code not in seen:
            seen.add(code)
            normalized.append(code)
    return normalized


def validate_config(config: ShieldConfig) -> ShieldConfig:
    """Validate all invariants of ShieldConfig and normalize canonical fields."""
    if config.schema_version < 1 or config.schema_version > SCHEMA_VERSION:
        raise ConfigError(
            f"Unsupported config schema_version={config.schema_version} "
            f"(supported: 1..{SCHEMA_VERSION})"
        )

    host = config.proxy.host.strip()
    if not host or any(ch.isspace() for ch in host):
        raise ConfigError(f"Invalid proxy host: {config.proxy.host!r}")
    config.proxy.host = host

    if isinstance(config.proxy.port, bool) or not (1 <= config.proxy.port <= 65535):
        raise ConfigError(f"Proxy port must be between 1 and 65535, got {config.proxy.port!r}")

    lang = config.language.strip().lower()
    if lang not in {"auto", "en", "ru"}:
        raise ConfigError(f"Unsupported language: {config.language!r}")
    config.language = lang

    client = config.proxy.client.strip().lower()
    if not client:
        raise ConfigError("Proxy client name must not be empty")
    config.proxy.client = client

    policy = config.geo_fencing.policy.strip().upper()
    if not policy:
        raise ConfigError("geo_fencing.policy must not be empty")
    config.geo_fencing.policy = policy

    config.geo_fencing.allowed_countries = normalize_country_codes(
        config.geo_fencing.allowed_countries,
        field_name="geo_fencing.allowed_countries",
    )
    config.geo_fencing.blocked_countries = normalize_country_codes(
        config.geo_fencing.blocked_countries,
        field_name="geo_fencing.blocked_countries",
    )

    if policy != "ANY" and not config.geo_fencing.allowed_countries:
        raise ConfigError("geo_fencing.allowed_countries cannot be empty unless policy is 'ANY'")

    if config.watchdog.poll_interval_ms < MIN_POLL_INTERVAL_MS:
        raise ConfigError(
            f"watchdog.poll_interval_ms must be >= {MIN_POLL_INTERVAL_MS}, "
            f"got {config.watchdog.poll_interval_ms}"
        )

    if config.watchdog.geoip_interval_sec < MIN_GEOIP_INTERVAL_SEC:
        raise ConfigError(
            f"watchdog.geoip_interval_sec must be >= {MIN_GEOIP_INTERVAL_SEC}, "
            f"got {config.watchdog.geoip_interval_sec}"
        )

    if not config.watchdog.geoip_endpoints:
        raise ConfigError("watchdog.geoip_endpoints must contain at least one URL")
    for endpoint in config.watchdog.geoip_endpoints:
        parsed = urlparse(endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ConfigError(f"Invalid Geo-IP endpoint URL: {endpoint!r}")

    return config


def config_to_dict(config: ShieldConfig) -> dict[str, Any]:
    """Serialize ShieldConfig into a JSON-compatible dictionary."""
    return {
        "schema_version": config.schema_version,
        "enabled": config.enabled,
        "language": config.language,
        "targets": {
            "claude_desktop": config.targets.claude_desktop,
            "vscode_claude_code": config.targets.vscode_claude_code,
            "claude_cli": config.targets.claude_cli,
        },
        "proxy": {
            "client": config.proxy.client,
            "protocol": config.proxy.protocol.value,
            "host": config.proxy.host,
            "port": config.proxy.port,
        },
        "geo_fencing": {
            "policy": config.geo_fencing.policy,
            "allowed_countries": list(config.geo_fencing.allowed_countries),
            "blocked_countries": list(config.geo_fencing.blocked_countries),
            "enforce_timezone": config.geo_fencing.enforce_timezone,
            "enforce_locale": config.geo_fencing.enforce_locale,
        },
        "watchdog": {
            "poll_interval_ms": config.watchdog.poll_interval_ms,
            "geoip_interval_sec": config.watchdog.geoip_interval_sec,
            "unauthorized_launch_action": config.watchdog.unauthorized_launch_action.value,
            "geoip_endpoints": list(config.watchdog.geoip_endpoints),
        },
        "installed_paths": {
            "claude_desktop_root": config.installed_paths.claude_desktop_root,
            "vscode_ext_dirs": list(config.installed_paths.vscode_ext_dirs),
            "claude_cli_path": config.installed_paths.claude_cli_path,
        },
    }


def _require_mapping(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"Expected object for {field_name}")
    return value


def _get_bool(mapping: dict[str, Any], key: str, default: bool, prefix: str) -> bool:
    if key not in mapping:
        return default
    value = mapping[key]
    if not isinstance(value, bool):
        raise ConfigError(f"Expected boolean for {prefix}{key}")
    return value


def _get_int(mapping: dict[str, Any], key: str, default: int, prefix: str) -> int:
    if key not in mapping:
        return default
    value = mapping[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"Expected integer for {prefix}{key}")
    return value


def _get_str(mapping: dict[str, Any], key: str, default: str, prefix: str) -> str:
    if key not in mapping:
        return default
    value = mapping[key]
    if not isinstance(value, str):
        raise ConfigError(f"Expected string for {prefix}{key}")
    return value


def _get_optional_str(mapping: dict[str, Any], key: str, prefix: str) -> str | None:
    if key not in mapping or mapping[key] is None:
        return None
    value = mapping[key]
    if not isinstance(value, str):
        raise ConfigError(f"Expected string or null for {prefix}{key}")
    return value


def _get_str_list(
    mapping: dict[str, Any],
    key: str,
    default: list[str],
    prefix: str,
) -> list[str]:
    if key not in mapping:
        return list(default)
    value = mapping[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"Expected list of strings for {prefix}{key}")
    return list(value)


def config_from_dict(raw: dict[str, Any]) -> ShieldConfig:
    """Deserialize and validate ShieldConfig from a raw JSON dictionary."""
    root = _require_mapping(raw, "config")

    targets_raw = _require_mapping(root.get("targets", {}), "targets")
    proxy_raw = _require_mapping(root.get("proxy", {}), "proxy")
    geo_raw = _require_mapping(root.get("geo_fencing", {}), "geo_fencing")
    watchdog_raw = _require_mapping(root.get("watchdog", {}), "watchdog")
    paths_raw = _require_mapping(root.get("installed_paths", {}), "installed_paths")

    protocol_str = _get_str(proxy_raw, "protocol", ProxyProtocol.HTTP.value, "proxy.")
    try:
        protocol = ProxyProtocol(protocol_str.strip().lower())
    except ValueError as exc:
        raise ConfigError(f"Unsupported proxy protocol: {protocol_str!r}") from exc

    action_str = _get_str(
        watchdog_raw,
        "unauthorized_launch_action",
        UnauthorizedAction.BLOCK.value,
        "watchdog.",
    )
    try:
        action = UnauthorizedAction(action_str.strip().lower())
    except ValueError as exc:
        raise ConfigError(f"Unsupported unauthorized_launch_action: {action_str!r}") from exc

    config = ShieldConfig(
        schema_version=_get_int(root, "schema_version", SCHEMA_VERSION, ""),
        enabled=_get_bool(root, "enabled", True, ""),
        language=_get_str(root, "language", "auto", ""),
        targets=TargetsConfig(
            claude_desktop=_get_bool(targets_raw, "claude_desktop", True, "targets."),
            vscode_claude_code=_get_bool(targets_raw, "vscode_claude_code", True, "targets."),
            claude_cli=_get_bool(targets_raw, "claude_cli", False, "targets."),
        ),
        proxy=ProxyConfig(
            client=_get_str(proxy_raw, "client", DEFAULT_PROXY_CLIENT, "proxy."),
            protocol=protocol,
            host=_get_str(proxy_raw, "host", DEFAULT_PROXY_HOST, "proxy."),
            port=_get_int(proxy_raw, "port", DEFAULT_PROXY_PORT, "proxy."),
        ),
        geo_fencing=GeoFencingConfig(
            policy=_get_str(geo_raw, "policy", DEFAULT_GEO_POLICY, "geo_fencing."),
            allowed_countries=_get_str_list(
                geo_raw,
                "allowed_countries",
                [DEFAULT_GEO_POLICY],
                "geo_fencing.",
            ),
            blocked_countries=_get_str_list(
                geo_raw,
                "blocked_countries",
                list(DEFAULT_BLOCKED_COUNTRIES),
                "geo_fencing.",
            ),
            enforce_timezone=_get_bool(geo_raw, "enforce_timezone", True, "geo_fencing."),
            enforce_locale=_get_str(
                geo_raw,
                "enforce_locale",
                DEFAULT_ENFORCE_LOCALE,
                "geo_fencing.",
            ),
        ),
        watchdog=WatchdogConfig(
            poll_interval_ms=_get_int(
                watchdog_raw,
                "poll_interval_ms",
                DEFAULT_POLL_INTERVAL_MS,
                "watchdog.",
            ),
            geoip_interval_sec=_get_int(
                watchdog_raw,
                "geoip_interval_sec",
                DEFAULT_GEOIP_INTERVAL_SEC,
                "watchdog.",
            ),
            unauthorized_launch_action=action,
            geoip_endpoints=_get_str_list(
                watchdog_raw,
                "geoip_endpoints",
                list(DEFAULT_GEOIP_ENDPOINTS),
                "watchdog.",
            ),
        ),
        installed_paths=InstalledPathsConfig(
            claude_desktop_root=_get_optional_str(
                paths_raw,
                "claude_desktop_root",
                "installed_paths.",
            ),
            vscode_ext_dirs=_get_str_list(
                paths_raw,
                "vscode_ext_dirs",
                [],
                "installed_paths.",
            ),
            claude_cli_path=_get_optional_str(
                paths_raw,
                "claude_cli_path",
                "installed_paths.",
            ),
        ),
    )
    return validate_config(config)


class ConfigManager:
    """Manages loading and atomic persistence of config.json."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path if path is not None else get_default_config_path()

    def exists(self) -> bool:
        """Return True if the configuration file exists on disk."""
        return self.path.is_file()

    def load(self) -> ShieldConfig:
        """Load and validate configuration from disk."""
        try:
            content = self.path.read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise ConfigError(f"Failed to read config file {self.path}: {exc}") from exc

        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Malformed JSON in {self.path}: {exc}") from exc

        if not isinstance(parsed, dict):
            raise ConfigError(f"Config root in {self.path} must be a JSON object")

        return config_from_dict(parsed)

    def load_or_default(self) -> ShieldConfig:
        """Load configuration if present, otherwise return validated defaults."""
        if not self.exists():
            return validate_config(ShieldConfig())
        return self.load()

    def save(self, config: ShieldConfig) -> Path:
        """Validate and atomically write configuration to disk."""
        validated = validate_config(config)
        payload = json.dumps(config_to_dict(validated), indent=2, ensure_ascii=False) + "\n"

        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ConfigError(
                f"Failed to create config directory {self.path.parent}: {exc}"
            ) from exc

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=".config-",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                tmp_file.write(payload)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

            if sys.platform != "win32":
                os.chmod(
                    tmp_path,
                    stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH,
                )

            os.replace(tmp_path, self.path)
        except OSError as exc:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise ConfigError(f"Failed to save config file {self.path}: {exc}") from exc

        return self.path
