"""Initial logging configuration for Sentinel FIM."""

from __future__ import annotations

import logging
import os
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

PACKAGE_LOGGER_NAME = "sentinel_fim"
DEFAULT_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
DEFAULT_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
MAX_LOG_BYTES = 100 * 1024 * 1024  # 100 MiB rotation upper bound
MAX_LOG_BACKUP_COUNT = 100

_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def sanitize_log_text(value: str) -> str:
    """Neutralize control characters, ANSI sequences, and newlines to prevent log injection."""
    cleaned = _ANSI_ESCAPE_RE.sub("", str(value))
    cleaned = cleaned.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    return _CONTROL_CHAR_RE.sub("?", cleaned)


class LogSanitizingFormatter(logging.Formatter):
    """Log formatter that neutralizes line breaks and ANSI control characters in formatted messages."""

    def formatMessage(self, record: logging.LogRecord) -> str:
        original_message = record.message
        original_name = record.name
        try:
            record.message = sanitize_log_text(original_message)
            record.name = sanitize_log_text(original_name)
            return super().formatMessage(record)
        finally:
            record.message = original_message
            record.name = original_name


def close_logger_handlers(logger: logging.Logger) -> None:
    """Close and detach all handlers registered on the given logger."""
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()


def configure_logging(
    level: str = "INFO",
    log_file: str | Path | None = None,
    console: bool = True,
    max_bytes: int = 5_242_880,
    backup_count: int = 5,
) -> logging.Logger:
    """Configure the Sentinel FIM package logger.

    Args:
        level: Logging level name (DEBUG, INFO, WARNING, ERROR, CRITICAL).
        log_file: Optional path for rotating file logs. Parent directories are
            created automatically when specified.
        console: Whether to attach a console stream handler.
        max_bytes: Maximum size in bytes before rotating the log file.
        backup_count: Number of rotated log files to retain.

    Returns:
        Configured ``sentinel_fim`` root logger instance.

    Raises:
        ValueError: If ``level``, ``max_bytes``, ``backup_count``, or ``log_file`` is invalid.
    """
    normalized_level = level.strip().upper()
    if normalized_level not in VALID_LOG_LEVELS:
        raise ValueError(
            f"Unsupported log level '{level}'. Expected one of: {', '.join(VALID_LOG_LEVELS)}"
        )
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0 or max_bytes > MAX_LOG_BYTES:
        raise ValueError(f"max_bytes must be a positive integer <= {MAX_LOG_BYTES}.")
    if (
        isinstance(backup_count, bool)
        or not isinstance(backup_count, int)
        or backup_count < 0
        or backup_count > MAX_LOG_BACKUP_COUNT
    ):
        raise ValueError(f"backup_count must be an integer between 0 and {MAX_LOG_BACKUP_COUNT}.")

    if log_file is not None:
        raw_log_path = str(log_file)
        if not raw_log_path.strip() or "\x00" in raw_log_path:
            raise ValueError("log_file must be non-empty and free of NUL bytes.")
        log_path = Path(raw_log_path)
        if log_path.is_symlink():
            raise ValueError(f"Refusing to write logs to symbolic link target: '{log_path}'.")
        if log_path.exists() and log_path.is_dir():
            raise ValueError(f"log_file path refers to a directory: '{log_path}'.")
    else:
        log_path = None

    logger = logging.getLogger(PACKAGE_LOGGER_NAME)
    close_logger_handlers(logger)
    logger.setLevel(getattr(logging, normalized_level))
    logger.propagate = False

    formatter = LogSanitizingFormatter(fmt=DEFAULT_LOG_FORMAT, datefmt=DEFAULT_DATE_FORMAT)

    if console:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            filename=log_path,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        try:
            os.chmod(log_path, 0o600)
        except OSError:
            pass

    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a child logger under the ``sentinel_fim`` hierarchy."""
    if not name:
        return logging.getLogger(PACKAGE_LOGGER_NAME)
    if name == PACKAGE_LOGGER_NAME or name.startswith(f"{PACKAGE_LOGGER_NAME}."):
        return logging.getLogger(name)
    return logging.getLogger(f"{PACKAGE_LOGGER_NAME}.{name}")
