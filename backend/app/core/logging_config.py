"""Centralized logging configuration with automatic secret redaction."""

from __future__ import annotations

import logging
import sys

from app.core.redaction import RedactionEngine


class SecretRedactingFilter(logging.Filter):
    """Logging filter that scrubs raw secret formats before log emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if record.name == "uvicorn.access" and isinstance(record.args, tuple) and len(record.args) == 5:
                record.msg = RedactionEngine.redact_text(str(record.msg))
                record.args = tuple(
                    RedactionEngine.redact_text(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            else:
                rendered = record.getMessage()
                record.msg = RedactionEngine.redact_text(rendered)
                record.args = ()
        except Exception:
            record.msg = "[LOG REDACTION ERROR]"
            record.args = ()
        return True


def configure_logging(level_name: str = "INFO") -> None:
    """Configure application-wide redacted logging."""
    level = getattr(logging, level_name.upper(), logging.INFO)
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    root = logging.getLogger()
    root.setLevel(level)

    if not root.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(formatter)
        root.addHandler(handler)

    redactor = SecretRedactingFilter()
    for handler in root.handlers:
        handler.setFormatter(formatter)
        if not any(isinstance(f, SecretRedactingFilter) for f in handler.filters):
            handler.addFilter(redactor)

    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access", "httpx"):
        lg = logging.getLogger(logger_name)
        if not any(isinstance(f, SecretRedactingFilter) for f in lg.filters):
            lg.addFilter(redactor)
