"""Safe mapping from core exceptions to user-facing messages."""

from __future__ import annotations

import math

from vaultx.errors import (
    InvalidMasterPasswordError,
    PolicyViolationError,
    ThrottledError,
    VaultIntegrityError,
    VaultLockedError,
)


def to_ui_message(exc: BaseException) -> str:
    """Map known errors without exposing paths, values or exception details."""
    if isinstance(exc, InvalidMasterPasswordError):
        return "Incorrect master password."
    if isinstance(exc, ThrottledError):
        return f"Too many attempts. Try again in {math.ceil(exc.retry_after)} seconds."
    if isinstance(exc, VaultIntegrityError):
        return "The vault data looks damaged or modified. Restore a backup."
    if isinstance(exc, VaultLockedError):
        return "The vault is locked."
    if isinstance(exc, PolicyViolationError):
        return str(exc)
    return "Something went wrong."


class UiError(RuntimeError):
    """An exception carrying a safe message for the interface."""

    def __init__(self, message: str) -> None:
        super().__init__(message)


def raise_ui_error(exc: BaseException) -> None:
    """Raise a ``UiError`` corresponding to a core exception."""
    raise UiError(to_ui_message(exc)) from None
