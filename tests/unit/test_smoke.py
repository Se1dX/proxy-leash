"""Basic package smoke tests."""

from proxy_leash import __version__
from proxy_leash.__main__ import main


def test_version_is_defined() -> None:
    assert __version__ == "0.1.0"


def test_entrypoint_returns_zero() -> None:
    assert main([]) == 0
