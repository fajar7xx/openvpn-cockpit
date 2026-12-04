"""Persistent application event log (separate from the OpenVPN daemon log)."""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOGGER_NAME = "openvpn_cockpit"
_MAX_BYTES = 512 * 1024
_BACKUP_COUNT = 5


def app_log_path(base_dir: Path) -> Path:
    return Path(base_dir) / "logs" / "app.log"


def setup_logging(base_dir: Path) -> Path | None:
    """Attach a rotating file handler once. Returns the log path, or None if unwritable."""
    logger = logging.getLogger(LOGGER_NAME)
    path = app_log_path(base_dir)
    for handler in logger.handlers:
        if isinstance(handler, RotatingFileHandler) and Path(handler.baseFilename) == path:
            return path

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(path, maxBytes=_MAX_BYTES, backupCount=_BACKUP_COUNT, encoding="utf-8")
    except OSError:
        return None

    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return path


def install_excepthook() -> None:
    """Record uncaught exceptions in the app log before the default handler prints them."""
    previous = sys.excepthook

    def hook(exc_type, exc, tb) -> None:
        if not issubclass(exc_type, KeyboardInterrupt):
            logging.getLogger(LOGGER_NAME).critical("uncaught exception", exc_info=(exc_type, exc, tb))
        previous(exc_type, exc, tb)

    sys.excepthook = hook
