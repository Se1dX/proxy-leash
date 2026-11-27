"""Unit tests for IPC-safe logging configuration."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from proxy_leash.core.logging_setup import LOG_FILE_NAME, configure_logging

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def test_ipc_silent_never_writes_to_stdio(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = configure_logging(
        logging.DEBUG,
        log_dir=tmp_path,
        ipc_silent=True,
        console=True,
    )
    logger.error("sensitive ipc diagnostic")

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""

    log_file = tmp_path / LOG_FILE_NAME
    assert log_file.is_file()
    assert "sensitive ipc diagnostic" in log_file.read_text(encoding="utf-8")

    # Release file handles before tmp_path cleanup on Windows
    configure_logging(log_dir=tmp_path / "reset", ipc_silent=True)


def test_console_mode_writes_only_to_stderr(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = configure_logging(
        logging.INFO,
        log_dir=tmp_path,
        ipc_silent=False,
        console=True,
    )
    logger.warning("proxy warning message")

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "proxy warning message" in captured.err

    configure_logging(log_dir=tmp_path / "reset", ipc_silent=True)


def test_reconfiguration_does_not_duplicate_handlers(tmp_path: Path) -> None:
    logger = configure_logging(log_dir=tmp_path, ipc_silent=False, console=True)
    assert len(logger.handlers) == 2

    logger = configure_logging(log_dir=tmp_path, ipc_silent=True, console=True)
    assert len(logger.handlers) == 1

    configure_logging(log_dir=tmp_path / "reset", ipc_silent=True)


def test_unwritable_log_dir_falls_back_to_null_handler(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _deny_mkdir(self: Path, *_args: object, **_kwargs: object) -> None:
        raise PermissionError("access denied")

    monkeypatch.setattr(type(tmp_path), "mkdir", _deny_mkdir)
    logger = configure_logging(log_dir=tmp_path / "denied", ipc_silent=True)
    assert len(logger.handlers) == 1
    assert isinstance(logger.handlers[0], logging.NullHandler)
