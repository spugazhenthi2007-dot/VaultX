"""Structured, secret-free audit logging.

The public logging entry point accepts only an :class:`Event` and an optional
integer credential id. There is intentionally no free-text parameter, so a
secret cannot be logged by accident.
"""

from __future__ import annotations

import logging
import os
import sys
from enum import Enum
from logging.handlers import RotatingFileHandler
from pathlib import Path
from types import TracebackType

LOG_MAX_BYTES = 256_000
LOG_BACKUP_COUNT = 3
LOG_FILE_NAME = "vaultx.log"


class Event(str, Enum):  # noqa: UP042
    """Auditable actions; values are stable log tokens."""

    UNLOCK_OK = "unlock_ok"
    UNLOCK_FAIL = "unlock_fail"
    RECOVERY_UNLOCK = "recovery_unlock"
    LOCK = "lock"
    AUTOLOCK = "autolock"
    REVEAL = "reveal"
    COPY = "copy"
    ADD = "add"
    EDIT = "edit"
    DELETE = "delete"
    IMPORT = "import"
    EXPORT = "export"
    BACKUP = "backup"
    RESTORE = "restore"
    PASSWORD_CHANGED = "password_changed"  # nosec B105  # noqa: S105
    RECOVERY_KEY_CREATED = "recovery_key_created"
    INTEGRITY_FAIL = "integrity_fail"
    THROTTLED = "throttled"
    MIGRATED = "migrated"
    KDF_UPGRADED = "kdf_upgraded"


_LOGGER = logging.getLogger("vaultx.audit")
_LOGGER.addHandler(logging.NullHandler())
_LOGGER.propagate = False


def configure_logging(data_dir: Path) -> None:
    """Configure the rotating audit log inside ``data_dir``."""
    directory = Path(data_dir)
    directory.mkdir(parents=True, exist_ok=True)
    log_path = directory / LOG_FILE_NAME
    for handler in list(_LOGGER.handlers):
        _LOGGER.removeHandler(handler)
        handler.close()
    handler = RotatingFileHandler(
        log_path,
        maxBytes=LOG_MAX_BYTES,
        backupCount=LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    )
    _LOGGER.addHandler(handler)
    _LOGGER.setLevel(logging.INFO)
    if os.name != "nt":
        from contextlib import suppress

        with suppress(OSError):
            os.chmod(log_path, 0o600)
    install_exception_hooks()


def log_event(
    event: Event,
    *,
    credential_id: int | None = None,
) -> None:
    """Record an audit event without accepting free text."""
    if not isinstance(event, Event):
        raise TypeError("Audit events must be Event members.")
    if credential_id is None:
        _LOGGER.info("%s", event.name)
        return
    if isinstance(credential_id, bool) or not isinstance(credential_id, int):
        raise TypeError("credential_id must be an integer or None.")
    _LOGGER.info("%s id=%d", event.name, credential_id)


def _exception_location(tb: TracebackType | None) -> str:
    if tb is None:
        return "unknown:0"
    while tb.tb_next is not None:
        tb = tb.tb_next
    module = tb.tb_frame.f_globals.get("__name__", "unknown")
    return f"{module}:{tb.tb_lineno}"


def handle_uncaught(
    exc_type: type[BaseException],
    exc_value: BaseException,
    tb: TracebackType | None,
) -> None:
    """Log only the exception type and its final module:line location."""
    _LOGGER.error(
        "uncaught %s at %s",
        exc_type.__name__,
        _exception_location(tb),
    )


def tk_report_callback_exception(
    exc_type: type[BaseException],
    exc_value: BaseException,
    tb: TracebackType | None,
) -> None:
    """Tk callback hook that logs without exception text."""
    _LOGGER.error(
        "ui_exception %s at %s",
        exc_type.__name__,
        _exception_location(tb),
    )


def install_exception_hooks() -> None:
    """Install the process-wide uncaught-exception hook."""
    sys.excepthook = handle_uncaught
