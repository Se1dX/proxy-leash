"""Unit tests for configuration models, validation, and atomic persistence."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from proxy_leash.core.config import (
    ConfigError,
    ConfigManager,
    config_from_dict,
    config_to_dict,
    normalize_country_codes,
    validate_config,
)
from proxy_leash.core.models import (
    GeoFencingConfig,
    ProxyConfig,
    ProxyProtocol,
    ShieldConfig,
    UnauthorizedAction,
)

if TYPE_CHECKING:
    from pathlib import Path


def test_default_config_roundtrip(tmp_path: Path) -> None:
    cfg_path = tmp_path / "nested" / "config.json"
    manager = ConfigManager(cfg_path)

    assert not manager.exists()
    default_cfg = manager.load_or_default()
    assert default_cfg.proxy.port == 10809
    assert default_cfg.proxy.protocol is ProxyProtocol.HTTP
    assert default_cfg.geo_fencing.policy == "GB"
    assert default_cfg.geo_fencing.blocked_countries == ["RU", "BY"]
    assert default_cfg.watchdog.unauthorized_launch_action is UnauthorizedAction.BLOCK
    assert default_cfg.targets.claude_cli is False

    saved = manager.save(default_cfg)
    assert saved == cfg_path
    assert manager.exists()

    # Ensure no leftover atomic temp files
    assert [p.name for p in cfg_path.parent.iterdir()] == ["config.json"]

    loaded = manager.load()
    assert loaded == default_cfg


def test_proxy_url_formatting() -> None:
    http_proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="127.0.0.1", port=10809)
    assert http_proxy.url == "http://127.0.0.1:10809"
    assert http_proxy.chromium_proxy_server == "http://127.0.0.1:10809"

    socks_proxy = ProxyConfig(protocol=ProxyProtocol.SOCKS5H, host="127.0.0.1", port=10808)
    assert socks_proxy.url == "socks5h://127.0.0.1:10808"
    assert socks_proxy.chromium_proxy_server == "socks5://127.0.0.1:10808"


def test_country_code_normalization() -> None:
    result = normalize_country_codes(["gb", " de ", "GB", "nl"], field_name="test")
    assert result == ["GB", "DE", "NL"]


@pytest.mark.parametrize("bad_code", ["", "G", "USA", "12", "РФ"])
def test_invalid_country_code_rejected(bad_code: str) -> None:
    with pytest.raises(ConfigError, match="Invalid ISO country code"):
        normalize_country_codes([bad_code], field_name="test")


def test_any_policy_allows_empty_allowed_list() -> None:
    cfg = ShieldConfig(
        geo_fencing=GeoFencingConfig(
            policy="ANY",
            allowed_countries=[],
            blocked_countries=["RU", "BY"],
        )
    )
    validated = validate_config(cfg)
    assert validated.geo_fencing.policy == "ANY"
    assert validated.geo_fencing.allowed_countries == []


def test_non_any_policy_requires_allowed_countries() -> None:
    cfg = ShieldConfig(
        geo_fencing=GeoFencingConfig(
            policy="GB",
            allowed_countries=[],
        )
    )
    with pytest.raises(ConfigError, match="cannot be empty"):
        validate_config(cfg)


@pytest.mark.parametrize("bad_port", [0, -1, 65536, True])
def test_invalid_proxy_port_rejected(bad_port: int) -> None:
    raw = config_to_dict(ShieldConfig())
    raw["proxy"]["port"] = bad_port
    with pytest.raises(ConfigError):
        config_from_dict(raw)


def test_invalid_schema_version_rejected() -> None:
    raw = config_to_dict(ShieldConfig())
    raw["schema_version"] = 99
    with pytest.raises(ConfigError, match="Unsupported config schema_version"):
        config_from_dict(raw)


def test_invalid_protocol_rejected() -> None:
    raw = config_to_dict(ShieldConfig())
    raw["proxy"]["protocol"] = "ftp"
    with pytest.raises(ConfigError, match="Unsupported proxy protocol"):
        config_from_dict(raw)


def test_invalid_geoip_endpoint_rejected() -> None:
    raw = config_to_dict(ShieldConfig())
    raw["watchdog"]["geoip_endpoints"] = ["not-a-url"]
    with pytest.raises(ConfigError, match="Invalid Geo-IP endpoint URL"):
        config_from_dict(raw)


def test_malformed_json_raises_config_error(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text("{broken json", encoding="utf-8")
    manager = ConfigManager(cfg_path)
    with pytest.raises(ConfigError, match="Malformed JSON"):
        manager.load()


def test_non_object_json_raises_config_error(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    manager = ConfigManager(cfg_path)
    with pytest.raises(ConfigError, match="must be a JSON object"):
        manager.load()
