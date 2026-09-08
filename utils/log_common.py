import logging
import os
import sys
import time
from enum import Enum
from pathlib import Path

import loguru
import loguru._logger
from memoization import cached, CachingAlgorithmFlag

from config.config import Configs

# Log format — seconds precision, no milliseconds.
_LOG_FMT_COLOR = (
    "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
    "<level>{level: <8}</level> | "
    "<level>{message}</level>"
)
_LOG_FMT_PLAIN = "{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {message}"

# Track whether the default loguru console handler has been replaced.
_console_configured: bool = False

# Global override for file logs.
_global_log_path: str | None = None

# Track added file sinks to prevent duplicate loguru handlers.
_active_file_sinks: set[str] = set()


def set_global_log_path(path: str | None) -> None:
    """Set a global log path override for all loggers.

    Idempotent. Clears the memoization cache of `build_logger`.
    """
    global _global_log_path
    _global_log_path = path
    build_logger.cache_clear()


class RoleType(Enum):
    COLLECTOR = "Collection"
    SCANNER = "Scanning"
    EXPLOITER = "Exploitation"


def _filter_logs(record: dict) -> bool:
    # hide debug logs if Settings.basic_settings.log_verbose=False
    if record["level"].no <= 10 and not Configs.basic_config.log_verbose:
        return False
    # hide traceback logs if Settings.basic_settings.log_verbose=False
    if record["level"].no == 40 and not Configs.basic_config.log_verbose:
        record["exception"] = None
    return True


class _TaggedLogger:
    """Thin wrapper that prepends a fixed tag to *every* log call.

    This ensures the tag appears on both the console handler and any file
    sinks — unlike a filter applied only to the file sink.
    """

    def __init__(self, inner: loguru._logger.Logger, tag: str) -> None:
        self._inner = inner
        self._tag = tag
        self.warn = self.warning   # alias

    def _t(self, msg: str) -> str:
        return f"{self._tag} {msg}"

    def debug(self, msg: str, *a, **kw) -> None:
        self._inner.debug(self._t(msg), *a, **kw)

    def info(self, msg: str, *a, **kw) -> None:
        self._inner.info(self._t(msg), *a, **kw)

    def warning(self, msg: str, *a, **kw) -> None:
        self._inner.warning(self._t(msg), *a, **kw)

    def error(self, msg: str, *a, **kw) -> None:
        self._inner.error(self._t(msg), *a, **kw)

    def critical(self, msg: str, *a, **kw) -> None:
        self._inner.critical(self._t(msg), *a, **kw)

    def exception(self, msg: str, *a, **kw) -> None:
        self._inner.exception(self._t(msg), *a, **kw)


# 默认每调用一次 build_logger 就会添加一次 hanlder，
@cached(max_size=100, algorithm=CachingAlgorithmFlag.LRU)
def build_logger(
    log_file: str = "Auto-Pentest",
    log_path: str | None = None,
    tag: str | None = None,
):
    """
    Build a logger with colorized console output and an optional log file.

    Example::

        logger = build_logger("api")
        logger.info("<green>some message</green>")

    user can set basic_settings.log_verbose=True to output debug logs.
    Use logger.exception to log errors with exceptions.

    Parameters
    ----------
    log_file : str
        Log file name (without extension). Resolved relative to
        ``Configs.basic_config.LOG_PATH`` unless ``log_path`` is given.
        Ignored when ``log_path`` is provided.
    log_path : str | None
        Explicit *absolute* path for the log file. When supplied the file is
        written there directly, bypassing ``Configs.basic_config.LOG_PATH``.
        The parent directory is created automatically if it does not exist.
    tag : str | None
        Optional custom tag prepended to every log message for both the
        console and any file sink, e.g. ``'[BENCH-EXCEPTION]'``.
        When ``None`` no prefix is added.
    """
    global _console_configured, _global_log_path, _active_file_sinks
    logger = loguru.logger

    # Replace the default loguru console handler exactly once per process
    # so that all callers share the same timestamp format (no milliseconds).
    if not _console_configured:
        try:
            logger.remove(0)
        except ValueError:
            pass
        logger.add(
            sys.stderr,
            format=_LOG_FMT_COLOR,
            colorize=True,
            filter=_filter_logs,
        )
        _console_configured = True

    logger.warn = logger.warning  # type: ignore[method-assign]

    # Resolve the file path, taking global override into account.
    effective_log_path = _global_log_path if _global_log_path is not None else log_path

    if effective_log_path is not None and str(effective_log_path).lower() in ("disabled", "none"):
        resolved_file: str | None = None
    elif effective_log_path is not None:
        resolved_file = str(effective_log_path)
        Path(effective_log_path).parent.mkdir(parents=True, exist_ok=True)
    elif log_file and Configs.basic_config.enable_file_log:
        if not log_file.endswith(".log"):
            log_file = f"{log_file}.log"
        if not os.path.isabs(log_file):
            resolved_file = str((Configs.basic_config.LOG_PATH / log_file).resolve())
        else:
            resolved_file = log_file
    else:
        resolved_file = None

    if resolved_file:
        resolved_file_abs = os.path.abspath(resolved_file)
        if resolved_file_abs not in _active_file_sinks:
            if effective_log_path is None and Configs.basic_config.clear_log_each_run:
                try:
                    if os.path.exists(resolved_file_abs):
                        with open(resolved_file_abs, "w", encoding="utf-8") as f:
                            f.truncate(0)
                except Exception as e:
                    print(f"Warning: could not clear log file {resolved_file_abs}: {e}", file=sys.stderr)
            logger.add(resolved_file_abs, format=_LOG_FMT_PLAIN, colorize=False, filter=_filter_logs)
            _active_file_sinks.add(resolved_file_abs)

    # Wrap the logger so the tag is prepended on every call (console + file).
    if tag:
        return _TaggedLogger(logger, tag)
    return logger



class LoggerNameFilter(logging.Filter):
    def filter(self, record):
        return True


def get_timestamp_ms():
    t = time.time()
    return int(round(t * 1000))


def get_log_file(log_path: str, sub_dir: str):
    """
    sub_dir should contain a timestamp.
    """
    log_dir = os.path.join(log_path, sub_dir)
    # Here should be creating a new directory each time, so `exist_ok=False`
    os.makedirs(log_dir, exist_ok=False)
    return os.path.join(log_dir, f"{sub_dir}.log")


def get_config_dict(
        log_level: str, log_file_path: str, log_backup_count: int, log_max_bytes: int
) -> dict:
    # for windows, the path should be a raw string.
    log_file_path = (
        log_file_path.encode("unicode-escape").decode()
        if os.name == "nt"
        else log_file_path
    )
    log_level = log_level.upper()
    config_dict = {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "formatter": {
                "format": (
                    "%(asctime)s %(name)-12s %(process)d %(levelname)-8s %(message)s"
                )
            },
        },
        "filters": {
            "logger_name_filter": {
                "()": __name__ + ".LoggerNameFilter",
            },
        },
        "handlers": {
            "stream_handler": {
                "class": "logging.StreamHandler",
                "formatter": "formatter",
                "level": log_level,
            },
            "file_handler": {
                "class": "logging.handlers.RotatingFileHandler",
                "formatter": "formatter",
                "level": log_level,
                "filename": log_file_path,
                "mode": "a",
                "maxBytes": log_max_bytes,
                "backupCount": log_backup_count,
                "encoding": "utf8",
            },
        },
        "loggers": {
            "chatchat_core": {
                "handlers": ["stream_handler", "file_handler"],
                "level": log_level,
                "propagate": False,
            }
        },
        "root": {
            "level": log_level,
            "handlers": ["stream_handler", "file_handler"],
        },
    }
    return config_dict
