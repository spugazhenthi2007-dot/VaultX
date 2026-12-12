"""Compatibility-only helpers for migrating pre-DEK VaultX records.

Do not use these helpers for newly created credentials.
"""

import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vaultx.crypto.encryption import KEY_LENGTH

LEGACY_SALT_LENGTH = 16
LEGACY_NONCE_LENGTH = 12


def derive_legacy_key(master_password: str, salt: bytes) -> bytes:
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password cannot be empty.")
    if not isinstance(salt, bytes) or len(salt) != LEGACY_SALT_LENGTH:
        raise ValueError("Invalid legacy salt.")

    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=KEY_LENGTH,
        type=Type.ID,
    )


def encrypt_legacy_data(data: str, master_password: str) -> dict:
    """Test/migration fixture helper for the retired legacy format."""
    if not isinstance(data, str):
        raise TypeError("Legacy plaintext must be a string.")
    salt = os.urandom(LEGACY_SALT_LENGTH)
    nonce = os.urandom(LEGACY_NONCE_LENGTH)
    key = derive_legacy_key(master_password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, data.encode("utf-8"), None)
    return {"salt": salt, "nonce": nonce, "ciphertext": ciphertext}


def decrypt_legacy_data(encrypted_data: dict, master_password: str) -> str:
    try:
        salt = encrypted_data["salt"]
        nonce = encrypted_data["nonce"]
        ciphertext = encrypted_data["ciphertext"]
    except (KeyError, TypeError):
        raise ValueError("Invalid legacy encrypted-data structure.") from None

    if not isinstance(nonce, bytes) or len(nonce) != LEGACY_NONCE_LENGTH:
        raise ValueError("Invalid legacy nonce.")
    if not isinstance(ciphertext, bytes) or len(ciphertext) < 16:
        raise ValueError("Invalid legacy ciphertext.")

    key = derive_legacy_key(master_password, salt)
    return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")
