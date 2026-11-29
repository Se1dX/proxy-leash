"""Pre-launch environment synchronization and Chromium/Electron leak hardening."""

from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from proxy_leash.core.geoip import resolve_timezone

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from proxy_leash.core.models import ProxyConfig, ShieldConfig

SINGLETON_ARTIFACTS: tuple[str, ...] = (
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def build_host_resolver_rules(proxy: ProxyConfig) -> str:
    """Build Chromium --host-resolver-rules that block OS DNS leaks."""
    excludes = ["127.0.0.1", "localhost"]
    if proxy.host not in LOOPBACK_HOSTS:
        excludes.append(proxy.host)
    exclude_clauses = " , ".join(f"EXCLUDE {host}" for host in excludes)
    return f"MAP * ~NOTFOUND , {exclude_clauses}"


def build_chromium_flags(
    proxy: ProxyConfig,
    *,
    locale: str | None = "en-US",
) -> list[str]:
    """Build Chromium/Electron flags enforcing proxy routing and zero DNS/WebRTC leaks."""
    flags = [
        f"--proxy-server={proxy.chromium_proxy_server}",
        "--proxy-bypass-list=127.0.0.1;localhost;[::1]",
        f"--host-resolver-rules={build_host_resolver_rules(proxy)}",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    ]
    if locale:
        flags.append(f"--lang={locale}")
    return flags


def resolve_effective_timezone(
    config: ShieldConfig,
    *,
    detected_country: str | None = None,
) -> str | None:
    """Resolve the IANA timezone matching exit country or configured policy."""
    if not config.geo_fencing.enforce_timezone:
        return None
    if detected_country:
        return resolve_timezone(detected_country)
    if config.geo_fencing.allowed_countries:
        return resolve_timezone(config.geo_fencing.allowed_countries[0])
    return resolve_timezone("GB")


def build_proxy_env_vars(
    config: ShieldConfig,
    *,
    detected_country: str | None = None,
) -> dict[str, str]:
    """Build proxy and timezone environment overrides for isolated processes."""
    proxy_url = config.proxy.url
    env_vars: dict[str, str] = {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "NO_PROXY": "127.0.0.1,localhost,::1",
        "no_proxy": "127.0.0.1,localhost,::1",
    }
    tz = resolve_effective_timezone(config, detected_country=detected_country)
    if tz is not None:
        env_vars["TZ"] = tz
    return env_vars


def merge_process_env(
    config: ShieldConfig,
    *,
    detected_country: str | None = None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Merge proxy/TZ overrides into a copy of the base process environment."""
    merged = dict(os.environ if base_env is None else base_env)
    merged.update(build_proxy_env_vars(config, detected_country=detected_country))
    return merged


def get_claude_profile_dirs(
    user_home: Path,
    *,
    platform_name: str | None = None,
) -> list[Path]:
    """Return candidate Claude Desktop Electron profile directories."""
    plat = sys.platform if platform_name is None else platform_name
    if plat == "win32":
        dirs = [user_home / "AppData" / "Roaming" / "Claude"]
        packages_dir = user_home / "AppData" / "Local" / "Packages"
        if packages_dir.is_dir():
            for entry in sorted(packages_dir.glob("Claude_*")):
                msix_profile = entry / "LocalCache" / "Roaming" / "Claude"
                if msix_profile.is_dir():
                    dirs.append(msix_profile)
        return dirs
    if plat == "darwin":
        return [user_home / "Library" / "Application Support" / "Claude"]
    return [user_home / ".config" / "Claude"]


def cleanup_chromium_singleton_locks(profile_dirs: Sequence[Path]) -> list[Path]:
    """Remove stale SingletonLock/Cookie/Socket files (including broken symlinks)."""
    removed: list[Path] = []
    for profile_dir in profile_dirs:
        if not profile_dir.is_dir():
            continue
        for artifact in SINGLETON_ARTIFACTS:
            candidate = profile_dir / artifact
            if candidate.is_symlink() or candidate.exists():
                with contextlib.suppress(OSError):
                    candidate.unlink()
                    removed.append(candidate)
    return removed


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".tmp-",
            suffix=".json",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(serialized)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
    except OSError:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def sync_electron_locale(
    preferences_path: Path,
    *,
    locale: str = "en-US",
    create_if_missing: bool = False,
) -> bool:
    """Synchronize Electron Preferences locale fields to avoid locale mismatch."""
    data: dict[str, Any] = {}
    if preferences_path.is_file():
        try:
            raw = json.loads(preferences_path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            return False
        if not isinstance(raw, dict):
            return False
        data = raw
    elif not create_if_missing:
        return False

    intl = data.get("intl")
    if not isinstance(intl, dict):
        intl = {}
        data["intl"] = intl

    if (
        intl.get("accept_languages") == locale
        and intl.get("selected_languages") == locale
        and preferences_path.is_file()
    ):
        return False

    intl["accept_languages"] = locale
    intl["selected_languages"] = locale
    _atomic_write_json(preferences_path, data)
    return True
