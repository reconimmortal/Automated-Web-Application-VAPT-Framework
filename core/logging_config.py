"""Thread-safe logging configuration for Web VAPT Framework."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Dict, Optional
from config import config

_loggers: Dict[str, logging.Logger] = {}


def setup_logger(name: str = "web_vapt", level: Optional[str] = None) -> logging.Logger:
    """Configure and return a structured logger instance with console and file handlers."""
    if name in _loggers:
        return _loggers[name]

    logger = logging.getLogger(name)
    log_level = getattr(logging, (level or config.LOG_LEVEL).upper(), logging.INFO)
    logger.setLevel(log_level)

    if not logger.handlers:
        formatter = logging.Formatter(
            fmt="[%(asctime)s] [%(levelname)s] [%(name)s]: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(formatter)
        console_handler.setLevel(log_level)
        logger.addHandler(console_handler)

        try:
            config.LOGS_DIR.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(config.LOG_FILE, encoding="utf-8")
            file_handler.setFormatter(formatter)
            file_handler.setLevel(log_level)
            logger.addHandler(file_handler)
        except Exception:
            pass

    logger.propagate = False
    _loggers[name] = logger
    return logger


def get_logger(name: str = "web_vapt") -> logging.Logger:
    """Retrieve an existing logger or initialize one if not yet active."""
    if name in _loggers:
        return _loggers[name]
    return setup_logger(name)
