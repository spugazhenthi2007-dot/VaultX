"""Argon2id key derivation with stored, bounded parameters."""

from __future__ import annotations

import os
import unicodedata
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw

from vaultx.crypto.constants import KEY_LENGTH, SALT_LENGTH
from vaultx.errors import UnsupportedVaultVersionError

SUPPORTED_KDF_NAME = "argon2id"


@dataclass(frozen=True)
class KdfParams:
    """Parameters for one Argon2id derivation, stored alongside a key slot."""

    time_cost: int
    memory_kib: int
    parallelism: int
    name: str = SUPPORTED_KDF_NAME

    def validate(self) -> None:
        """Reject unsupported or unsafe parameter values before hashing."""
        if self.name != SUPPORTED_KDF_NAME:
            raise UnsupportedVaultVersionError(
                "Unsupported key derivation parameters."
            )
        if not 1 <= self.time_cost <= 10:
            raise UnsupportedVaultVersionError(
                "Unsupported key derivation parameters."
            )
        if not 1 <= self.parallelism <= 16:
            raise UnsupportedVaultVersionError(
                "Unsupported key derivation parameters."
            )
        if not 8 * self.parallelism <= self.memory_kib <= 1_048_576:
            raise UnsupportedVaultVersionError(
                "Unsupported key derivation parameters."
            )

    def aad_text(self) -> str:
        """Return the canonical parameter text bound into slot AAD."""
        return (
            f"{self.name}:{self.time_cost}:"
            f"{self.memory_kib}:{self.parallelism}"
        )

    def is_weaker_than(self, other: KdfParams) -> bool:
        """Return True if any cost dimension is lower than ``other``."""
        return (
            self.time_cost < other.time_cost
            or self.memory_kib < other.memory_kib
            or self.parallelism < other.parallelism
        )


DEFAULT_PARAMS = KdfParams(time_cost=3, memory_kib=65536, parallelism=4)


def normalize_password(password: str) -> bytes:
    """Normalize a password with NFKC and encode it as UTF-8."""
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def derive_kek(
    password: str,
    salt: bytes,
    params: KdfParams | None = None,
    *,
    normalize: bool = True,
) -> bytes:
    """Derive a 256-bit key-encryption key from a password.

    ``params`` defaults to the current module-level :data:`DEFAULT_PARAMS`,
    which is read at call time so tests can patch it.
    """
    selected = params if params is not None else DEFAULT_PARAMS
    selected.validate()

    if not isinstance(salt, bytes) or len(salt) != SALT_LENGTH:
        raise ValueError("Salt must be exactly 16 bytes.")
    if not isinstance(password, str) or not password.strip():
        raise ValueError("Master password cannot be empty.")

    secret = normalize_password(password) if normalize else password.encode("utf-8")
    return hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=selected.time_cost,
        memory_cost=selected.memory_kib,
        parallelism=selected.parallelism,
        hash_len=KEY_LENGTH,
        type=Type.ID,
    )


def generate_salt() -> bytes:
    """Return a fresh cryptographically random salt."""
    return os.urandom(SALT_LENGTH)
