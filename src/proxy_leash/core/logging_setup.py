"""IPC-safe structured logging with rotating file handlers."""

from __future__ import annotations

import contextlib
import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOGGER_NAME = "proxy_leash"
LOG_FILE_NAME = "proxy-leash.log"
MAX_LOG_BYTES = 2 * 1024 * 1024
BACKUP_COUNT = 3
LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"


def get_default_log_dirs() -> list[Path]:
    """Return ordered candidate log directories (system first, user fallback)."""
    if sys.platform == "win32":
        program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        local_app_data = Path(
            os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        )
        return [
            program_data / "ProxyLeash" / "logs",
            local_app_data / "ProxyLeash" / "logs",
        ]

    xdg_state = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state")))
    return [
        Path("/var/log/proxy-leash"),
        xdg_state / "proxy-leash" / "logs",
    ]


def _close_existing_handlers(logger: logging.Logger) -> None:
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        with contextlib.suppress(OSError):
            handler.close()


def _create_file_handler(candidate_dirs: list[Path]) -> RotatingFileHandler | None:
    formatter = logging.Formatter(LOG_FORMAT)
    for directory in candidate_dirs:
        try:
            directory.mkdir(parents=True, exist_ok=True)
            log_path = directory / LOG_FILE_NAME
            handler = RotatingFileHandler(
                log_path,
                maxBytes=MAX_LOG_BYTES,
                backupCount=BACKUP_COUNT,
                encoding="utf-8",
            )
            handler.setFormatter(formatter)
        except OSError:
            continue
        else:
            return handler
    return None


def configure_logging(
    level: int = logging.INFO,
    *,
    log_dir: Path | None = None,
    ipc_silent: bool = False,
    console: bool = False,
) -> logging.Logger:
    """Configure application logging while strictly protecting stdio IPC channels.

    When ``ipc_silent`` is True, stdout and stderr are never written to, even if
    ``console`` is requested. This guarantees VS Code stdio IPC remains intact.
    """
    logger = logging.getLogger(LOGGER_NAME)
    _close_existing_handlers(logger)
    logger.setLevel(level)
    logger.propagate = False

    candidates = [log_dir] if log_dir is not None else get_default_log_dirs()
    file_handler = _create_file_handler(candidates)
    if file_handler is not None:
        logger.addHandler(file_handler)

    if console and not ipc_silent:
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(logging.Formatter(LOG_FORMAT))
        logger.addHandler(stream_handler)

    if not logger.handlers:
        logger.addHandler(logging.NullHandler())

    return logger
