import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vaultx.crypto.encryption import KEY_LENGTH, NONCE_LENGTH
from vaultx.crypto.kdf import SALT_LENGTH, derive_kek

DEK_AAD = b"VaultX:DEK:version:1"


def create_protected_dek(master_password: str) -> dict:
    """Generate a random DEK and protect it using a password-derived KEK."""
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password cannot be empty.")

    dek = os.urandom(KEY_LENGTH)
    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)

    kek = derive_kek(master_password, salt, normalize=False)
    wrapped_dek = AESGCM(kek).encrypt(nonce, dek, DEK_AAD)

    return {
        "version": 1,
        "salt": salt,
        "nonce": nonce,
        "wrapped_dek": wrapped_dek,
    }


def unlock_dek(master_password: str, protected_dek: dict) -> bytes:
    """Recover the DEK after authenticating the master password."""
    try:
        if protected_dek["version"] != 1:
            raise ValueError("Unsupported key format.")

        salt = protected_dek["salt"]
        nonce = protected_dek["nonce"]
        wrapped_dek = protected_dek["wrapped_dek"]

        if not isinstance(salt, bytes) or len(salt) != SALT_LENGTH:
            raise ValueError("Invalid key salt.")

        if not isinstance(nonce, bytes) or len(nonce) != NONCE_LENGTH:
            raise ValueError("Invalid key nonce.")

        if not isinstance(wrapped_dek, bytes):
            raise ValueError("Invalid protected key.")

        kek = derive_kek(master_password, salt, normalize=False)
        dek = AESGCM(kek).decrypt(nonce, wrapped_dek, DEK_AAD)

        if len(dek) != KEY_LENGTH:
            raise ValueError("Invalid data-encryption key.")

        return dek

    except InvalidTag:
        raise ValueError("Incorrect master password or corrupted vault.") from None

def rewrap_dek(dek: bytes, new_master_password: str) -> dict:
    """Protect an existing DEK with a newly derived KEK."""
    if not isinstance(dek, bytes) or len(dek) != KEY_LENGTH:
        raise ValueError("Invalid data-encryption key.")

    if (
        not isinstance(new_master_password, str)
        or not new_master_password.strip()
    ):
        raise ValueError("New master password cannot be empty.")

    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)

    kek = derive_kek(new_master_password, salt, normalize=False)

    wrapped_dek = AESGCM(kek).encrypt(
        nonce,
        dek,
        DEK_AAD,
    )

    return {
        "version": 1,
        "salt": salt,
        "nonce": nonce,
        "wrapped_dek": wrapped_dek,
    }
