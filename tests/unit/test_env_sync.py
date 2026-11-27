"""Unit tests for pre-launch environment sync and Chromium anti-leak flags."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from proxy_leash.core.env_sync import (
    build_chromium_flags,
    build_proxy_env_vars,
    cleanup_chromium_singleton_locks,
    get_claude_profile_dirs,
    merge_process_env,
    sync_electron_locale,
)
from proxy_leash.core.models import GeoFencingConfig, ProxyConfig, ProxyProtocol, ShieldConfig

if TYPE_CHECKING:
    from pathlib import Path


def test_build_chromium_flags_includes_dns_and_webrtc_hardening() -> None:
    proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="127.0.0.1", port=10809)
    flags = build_chromium_flags(proxy, locale="en-US")

    assert "--proxy-server=http://127.0.0.1:10809" in flags
    assert "--proxy-bypass-list=127.0.0.1;localhost;[::1]" in flags
    assert "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost" in flags
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in flags
    assert "--lang=en-US" in flags


def test_build_chromium_flags_excludes_remote_proxy_host() -> None:
    proxy = ProxyConfig(protocol=ProxyProtocol.HTTP, host="10.0.0.5", port=10809)
    flags = build_chromium_flags(proxy)

    resolver_flag = next(flag for flag in flags if flag.startswith("--host-resolver-rules="))
    assert "EXCLUDE 10.0.0.5" in resolver_flag


def test_build_proxy_env_overrides_corporate_no_proxy_and_sets_tz() -> None:
    cfg = ShieldConfig(
        proxy=ProxyConfig(protocol=ProxyProtocol.HTTP, host="127.0.0.1", port=10809),
        geo_fencing=GeoFencingConfig(policy="GB", allowed_countries=["GB"], enforce_timezone=True),
    )
    merged = merge_process_env(
        cfg,
        detected_country="DE",
        base_env={"NO_PROXY": "*.anthropic.com,corp.local", "PATH": "/usr/bin"},
    )

    assert merged["HTTP_PROXY"] == "http://127.0.0.1:10809"
    assert merged["HTTPS_PROXY"] == "http://127.0.0.1:10809"
    assert merged["NO_PROXY"] == "127.0.0.1,localhost,::1"
    assert merged["TZ"] == "Europe/Berlin"
    assert merged["PATH"] == "/usr/bin"


def test_build_proxy_env_skips_tz_when_disabled() -> None:
    cfg = ShieldConfig(
        geo_fencing=GeoFencingConfig(policy="GB", allowed_countries=["GB"], enforce_timezone=False)
    )
    env_vars = build_proxy_env_vars(cfg, detected_country="GB")
    assert "TZ" not in env_vars


def test_cleanup_chromium_singleton_locks(tmp_path: Path) -> None:
    profile = tmp_path / "Claude"
    profile.mkdir()
    (profile / "SingletonLock").write_text("stale", encoding="utf-8")
    (profile / "SingletonCookie").write_text("stale", encoding="utf-8")
    (profile / "Preferences").write_text("{}", encoding="utf-8")

    removed = cleanup_chromium_singleton_locks([profile])
    assert len(removed) == 2
    assert not (profile / "SingletonLock").exists()
    assert not (profile / "SingletonCookie").exists()
    assert (profile / "Preferences").is_file()


def test_sync_electron_locale_preserves_other_preferences(tmp_path: Path) -> None:
    prefs = tmp_path / "Preferences"
    prefs.write_text(json.dumps({"window": {"width": 1200}}), encoding="utf-8")

    changed = sync_electron_locale(prefs, locale="en-US")
    assert changed is True

    updated = json.loads(prefs.read_text(encoding="utf-8"))
    assert updated["window"] == {"width": 1200}
    assert updated["intl"]["accept_languages"] == "en-US"
    assert updated["intl"]["selected_languages"] == "en-US"

    # Idempotent second call
    assert sync_electron_locale(prefs, locale="en-US") is False


def test_get_claude_profile_dirs_discovers_windows_msix(tmp_path: Path) -> None:
    msix_dir = (
        tmp_path
        / "AppData"
        / "Local"
        / "Packages"
        / "Claude_pzs8sxrjxfjjc"
        / "LocalCache"
        / "Roaming"
        / "Claude"
    )
    msix_dir.mkdir(parents=True)

    dirs = get_claude_profile_dirs(tmp_path, platform_name="win32")
    assert (tmp_path / "AppData" / "Roaming" / "Claude") in dirs
    assert msix_dir in dirs
