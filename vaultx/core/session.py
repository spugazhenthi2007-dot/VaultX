"""An unlocked vault session holding the DEK and derived sub-keys in memory."""

from __future__ import annotations

import gc
import time
from collections.abc import Callable

from vaultx.crypto.constants import KEY_LENGTH, VAULT_ID_LENGTH
from vaultx.crypto.record_crypto import SubKeys, derive_subkeys
from vaultx.errors import VaultLockedError


class VaultSession:
    """A mutable, zeroable in-memory view of an unlocked vault."""

    def __init__(
        self,
        dek: bytes,
        vault_id: bytes,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(dek, bytes) or len(dek) != KEY_LENGTH:
            raise ValueError("Invalid vault data-encryption key.")
        if not isinstance(vault_id, bytes) or len(vault_id) != VAULT_ID_LENGTH:
            raise ValueError("Invalid vault identifier.")

        subkeys = derive_subkeys(dek, vault_id)
        self._dek = bytearray(dek)
        self._vault_id = bytes(vault_id)
        self._meta = bytearray(subkeys.meta)
        self._secret = bytearray(subkeys.secret)
        self._integrity = bytearray(subkeys.integrity)
        self._active = True
        self._clock = clock
        self._last_activity = clock()
        self._recovery_unlocked = False
        self._rollback_warning = False

    def _get_key(self) -> bytes:
        """Return a copy of the DEK or raise if the session is locked."""
        if not self._active:
            raise VaultLockedError("Vault is locked.")
        return bytes(self._dek)

    def _keys(self) -> SubKeys:
        """Return copies of the three sub-keys or raise if locked."""
        if not self._active:
            raise VaultLockedError("Vault is locked.")
        return SubKeys(
            meta=bytes(self._meta),
            secret=bytes(self._secret),
            integrity=bytes(self._integrity),
        )

    @property
    def vault_id(self) -> bytes:
        return self._vault_id

    @property
    def is_active(self) -> bool:
        return self._active

    @property
    def rollback_warning(self) -> bool:
        """Whether the keyring observed an older copy of this vault."""
        return self._rollback_warning

    def touch(self) -> None:
        """Record activity for idle-timeout tracking."""
        self._last_activity = self._clock()

    def idle_seconds(self) -> float:
        """Return seconds since the last activity."""
        return self._clock() - self._last_activity

    def lock(self) -> None:
        """Zero every key buffer and mark the session inactive (idempotent)."""
        for buffer in (self._dek, self._meta, self._secret, self._integrity):
            for index in range(len(buffer)):
                buffer[index] = 0
        self._active = False
        gc.collect()

    def __repr__(self) -> str:
        state = "active" if self._active else "locked"
        return f"<VaultSession {state}>"
