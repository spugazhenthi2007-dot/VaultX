"""Password and recovery key slots that wrap the vault DEK."""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vaultx.crypto import kdf
from vaultx.crypto.constants import (
    AAD_SLOT,
    KEY_LENGTH,
    LABEL_RECOVERY_KEK,
    NONCE_LENGTH,
    VAULT_ID_LENGTH,
)
from vaultx.crypto.kdf import KdfParams, derive_kek, generate_salt
from vaultx.errors import (
    InvalidMasterPasswordError,
    UnsupportedVaultVersionError,
)

SLOT_PASSWORD = "password"  # nosec B105  # noqa: S105
SLOT_RECOVERY = "recovery"
RECOVERY_KDF_NAME = "hkdf-sha256"

_AUTH_FAILURE = "Incorrect master password or damaged vault."


@dataclass(frozen=True)
class KeySlot:
    """One stored key-encryption-key slot."""

    slot_type: str
    kdf_name: str
    time_cost: int
    memory_kib: int
    parallelism: int
    salt: bytes
    nonce: bytes
    wrapped_dek: bytes


def slot_aad(
    vault_id: bytes,
    slot_type: str,
    kdf_name: str,
    time_cost: int,
    memory_kib: int,
    parallelism: int,
) -> bytes:
    """Bind a wrapped DEK to its vault and full parameter set."""
    if not isinstance(vault_id, bytes) or len(vault_id) != VAULT_ID_LENGTH:
        raise ValueError("Invalid vault identifier.")
    if slot_type not in (SLOT_PASSWORD, SLOT_RECOVERY):
        raise ValueError("Invalid slot type.")
    params = f"{kdf_name}:{time_cost}:{memory_kib}:{parallelism}"
    return (
        AAD_SLOT
        + vault_id
        + b"|"
        + slot_type.encode("ascii")
        + b"|"
        + params.encode("ascii")
    )


def _validate_material(dek: bytes, vault_id: bytes) -> None:
    if not isinstance(dek, bytes) or len(dek) != KEY_LENGTH:
        raise ValueError("Invalid data-encryption key.")
    if not isinstance(vault_id, bytes) or len(vault_id) != VAULT_ID_LENGTH:
        raise ValueError("Invalid vault identifier.")


def _slot_aad_for(slot: KeySlot, vault_id: bytes) -> bytes:
    return slot_aad(
        vault_id,
        slot.slot_type,
        slot.kdf_name,
        slot.time_cost,
        slot.memory_kib,
        slot.parallelism,
    )


def _unwrap(
    kek: bytes,
    slot: KeySlot,
    vault_id: bytes,
) -> bytes:
    try:
        dek = AESGCM(kek).decrypt(
            slot.nonce,
            slot.wrapped_dek,
            _slot_aad_for(slot, vault_id),
        )
    except InvalidTag:
        raise InvalidMasterPasswordError(_AUTH_FAILURE) from None
    if len(dek) != KEY_LENGTH:
        raise InvalidMasterPasswordError(_AUTH_FAILURE)
    return dek


def create_password_slot(
    dek: bytes,
    vault_id: bytes,
    password: str,
    params: KdfParams | None = None,
) -> KeySlot:
    """Create a fresh password slot wrapping ``dek``."""
    _validate_material(dek, vault_id)
    selected = params if params is not None else kdf.DEFAULT_PARAMS
    selected.validate()
    salt = generate_salt()
    kek = derive_kek(password, salt, selected)
    nonce = os.urandom(NONCE_LENGTH)
    wrapped = AESGCM(kek).encrypt(
        nonce,
        dek,
        slot_aad(
            vault_id,
            SLOT_PASSWORD,
            selected.name,
            selected.time_cost,
            selected.memory_kib,
            selected.parallelism,
        ),
    )
    return KeySlot(
        slot_type=SLOT_PASSWORD,
        kdf_name=selected.name,
        time_cost=selected.time_cost,
        memory_kib=selected.memory_kib,
        parallelism=selected.parallelism,
        salt=salt,
        nonce=nonce,
        wrapped_dek=wrapped,
    )


def unwrap_password_slot(
    slot: KeySlot,
    vault_id: bytes,
    password: str,
) -> bytes:
    """Rebuild the stored parameters, validate them, and unwrap the DEK."""
    params = KdfParams(
        time_cost=slot.time_cost,
        memory_kib=slot.memory_kib,
        parallelism=slot.parallelism,
        name=slot.kdf_name,
    )
    params.validate()
    kek = derive_kek(password, slot.salt, params)
    return _unwrap(kek, slot, vault_id)


def create_recovery_slot(
    dek: bytes,
    vault_id: bytes,
) -> tuple[KeySlot, bytes]:
    """Create a recovery slot and return it with the raw recovery key."""
    _validate_material(dek, vault_id)
    recovery_key = os.urandom(KEY_LENGTH)
    salt = generate_salt()
    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        info=LABEL_RECOVERY_KEK,
    ).derive(recovery_key)
    nonce = os.urandom(NONCE_LENGTH)
    wrapped = AESGCM(kek).encrypt(
        nonce,
        dek,
        slot_aad(vault_id, SLOT_RECOVERY, RECOVERY_KDF_NAME, 0, 0, 0),
    )
    return (
        KeySlot(
            slot_type=SLOT_RECOVERY,
            kdf_name=RECOVERY_KDF_NAME,
            time_cost=0,
            memory_kib=0,
            parallelism=0,
            salt=salt,
            nonce=nonce,
            wrapped_dek=wrapped,
        ),
        recovery_key,
    )


def unwrap_recovery_slot(
    slot: KeySlot,
    vault_id: bytes,
    recovery_key: bytes,
) -> bytes:
    """Unwrap the DEK using a parsed raw recovery key."""
    if slot.kdf_name != RECOVERY_KDF_NAME:
        raise UnsupportedVaultVersionError("Unsupported key derivation parameters.")
    if not isinstance(recovery_key, bytes) or len(recovery_key) != KEY_LENGTH:
        raise InvalidMasterPasswordError(_AUTH_FAILURE)
    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=slot.salt,
        info=LABEL_RECOVERY_KEK,
    ).derive(recovery_key)
    return _unwrap(kek, slot, vault_id)


def rewrap_password_slot(
    dek: bytes,
    vault_id: bytes,
    new_password: str,
    params: KdfParams | None = None,
) -> KeySlot:
    """Create a replacement password slot with a fresh salt."""
    return create_password_slot(dek, vault_id, new_password, params)


def needs_kdf_upgrade(slot: KeySlot) -> bool:
    """Return True if an Argon2id slot is weaker than the current default."""
    if slot.kdf_name != "argon2id":
        return False
    stored = KdfParams(
        time_cost=slot.time_cost,
        memory_kib=slot.memory_kib,
        parallelism=slot.parallelism,
        name=slot.kdf_name,
    )
    return stored.is_weaker_than(kdf.DEFAULT_PARAMS)
