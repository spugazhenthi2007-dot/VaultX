
from argon2.low_level import Type, hash_secret_raw


ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # KiB: 64 MiB
ARGON2_PARALLELISM = 4
KEY_LENGTH = 32
SALT_LENGTH = 16


def derive_kek(master_password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key-encryption key using Argon2id."""
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password cannot be empty.")

    if not isinstance(salt, bytes) or len(salt) != SALT_LENGTH:
        raise ValueError("Salt must be exactly 16 bytes.")

    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=KEY_LENGTH,
        type=Type.ID,
    )
