"""Persisted failed-attempt throttling for authentication actions.

This is a speed bump for someone typing guesses at the keyboard. It is not
protection against offline attacks on a copied database: only Argon2id and a
strong master password protect there.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable

from vaultx.errors import ThrottledError, VaultIntegrityError
from vaultx.storage import database, vault_store

DELAYS: dict[int, float] = {1: 0.0, 2: 0.0, 3: 5.0, 4: 15.0, 5: 30.0, 6: 60.0}
MAX_DELAY = 300.0


def delay_for_attempt(attempts: int) -> float:
    """Return the lockout delay for the given failed-attempt count."""
    if attempts <= 0:
        return 0.0
    return float(DELAYS.get(attempts, MAX_DELAY))


class AttemptThrottle:
    """Track failed authentication attempts in the vault header."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock

    def _read(self) -> tuple[int, float]:
        try:
            with database.get_connection() as connection:
                if vault_store.read_header(connection) is None:
                    return 0, 0.0
                return vault_store.get_attempt_state(connection)
        except (sqlite3.Error, VaultIntegrityError):
            return 0, 0.0

    def _write(self, attempts: int, locked_until: float) -> None:
        try:
            with database.get_connection() as connection:
                if vault_store.read_header(connection) is None:
                    return
                vault_store.set_attempt_state(
                    connection, attempts, locked_until
                )
        except (sqlite3.Error, VaultIntegrityError):
            return

    def check(self) -> None:
        """Raise :class:`ThrottledError` while a lockout is still active."""
        _attempts, locked_until = self._read()
        remaining = locked_until - self._clock()
        if remaining > 0:
            raise ThrottledError(remaining)

    def record_failure(self) -> float:
        """Count one failure, persist the next lockout and return the delay."""
        attempts, _locked_until = self._read()
        attempts += 1
        delay = delay_for_attempt(attempts)
        self._write(attempts, self._clock() + delay)
        return delay

    def record_success(self) -> None:
        """Clear the failed-attempt state after a successful authentication."""
        self._write(0, 0.0)
