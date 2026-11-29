"""Placeholder for future macOS platform driver (pf + launchd)."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from proxy_leash.core.interfaces import PlatformBundle


def create_macos_bundle() -> PlatformBundle:
    """Raise NotImplementedError until macOS pf/launchd drivers are implemented."""
    raise NotImplementedError(
        "macOS platform driver (pf + launchd) is not implemented yet. "
        "Contributions welcome under src/proxy_leash/platforms/macos/."
    )
