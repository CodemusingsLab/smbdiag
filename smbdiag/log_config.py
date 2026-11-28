"""Configure logging
"""

import logging
import sys

from logging.handlers import RotatingFileHandler

def initialize_logger(
    name: str,
    log_file: str,
    timestamp: str = "%Y-%m-%d %H:%M:%S",
    verbose: bool = False,
) -> logging.Logger:
    """Configure logger `name` once; later calls return unchanged"""
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.propagate = False
    logger.setLevel(logging.DEBUG)

    log_format = logging.Formatter(
        fmt="%(asctime)s %(levelname)s %(name)s %(message)s",
        datefmt=timestamp
    )

    tty_out = logging.StreamHandler(sys.stderr)
    tty_out.setLevel(logging.DEBUG if verbose else logging.INFO)
    tty_out.setFormatter(log_format)
    logger.addHandler(tty_out)

    try:
        file_out = RotatingFileHandler(
            filename=log_file,
            encoding="utf-8",
            maxBytes=10 * 1024 * 1024,
            backupCount=5
        )
    except OSError as ex:
        logger.warning("Unable to save log file; disabling logging: %s", ex)
    else:
        file_out.setLevel(logging.DEBUG)
        file_out.setFormatter(log_format)
        logger.addHandler(file_out)

    return logger
