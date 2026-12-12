
from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
)

from vaultx.crypto.key_manager import (
    create_protected_dek,
    unlock_dek,
)


password_hasher = PasswordHasher()


def create_master_verifier(master_password: str) -> dict:
    """Legacy password verifier retained for migration compatibility."""
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password cannot be empty.")

    return {
        "password_hash": password_hasher.hash(master_password)
    }


def verify_master_password(
    master_password: str,
    stored_verifier: dict,
) -> bool:
    """Verify a legacy master-password verifier."""
    if not isinstance(master_password, str):
        return False

    try:
        return password_hasher.verify(
            stored_verifier["password_hash"],
            master_password,
        )
    except (
        VerifyMismatchError,
        VerificationError,
        KeyError,
        TypeError,
        AttributeError,
    ):
        return False


def create_vault_key(master_password: str) -> dict:
    """Generate a random DEK protected by an Argon2id-derived KEK."""
    return create_protected_dek(master_password)


def unlock_vault_key(master_password: str, protected_dek: dict) -> bytes:
    """Authenticate and recover the vault DEK."""
    return unlock_dek(master_password, protected_dek)
