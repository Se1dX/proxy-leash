"""Basic package smoke tests."""

from __future__ import annotations

import pytest

from proxy_leash import __version__
from proxy_leash.__main__ import main


def test_version_is_defined() -> None:
    assert __version__ == "0.1.0"


def test_entrypoint_version_flag_exits_cleanly() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
