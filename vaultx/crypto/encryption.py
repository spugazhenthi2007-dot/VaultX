"""AES-256-GCM encryption for new VaultX credential payloads."""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_LENGTH = 32
NONCE_LENGTH = 12


def credential_aad(credential_id: int) -> bytes:
    """Bind ciphertext to its database row to prevent record swapping."""
    if isinstance(credential_id, bool) or not isinstance(credential_id, int):
        raise TypeError("Credential ID must be an integer.")
    if credential_id <= 0:
        raise ValueError("Credential ID must be positive.")
    return b"VaultX:credential:v1:" + str(credential_id).encode("ascii")


def encrypt_data(data: bytes, key: bytes, aad: bytes | None = None) -> dict:
    """Encrypt bytes with a 256-bit key and a fresh 96-bit nonce."""
    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes.")
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
        raise ValueError("Encryption key must be exactly 32 bytes.")
    if aad is not None and not isinstance(aad, bytes):
        raise TypeError("AAD must be bytes or None.")

    nonce = os.urandom(NONCE_LENGTH)
    ciphertext = AESGCM(key).encrypt(nonce, data, aad)
    return {"nonce": nonce, "ciphertext": ciphertext}


def decrypt_data(
    encrypted_data: dict,
    key: bytes,
    aad: bytes | None = None,
) -> bytes:
    """Authenticate and decrypt an AES-256-GCM payload."""
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
        raise ValueError("Encryption key must be exactly 32 bytes.")
    if not isinstance(encrypted_data, dict):
        raise TypeError("Encrypted data must be a dictionary.")

    try:
        nonce = encrypted_data["nonce"]
        ciphertext = encrypted_data["ciphertext"]
    except KeyError:
        raise ValueError("Invalid encrypted-data structure.") from None

    if not isinstance(nonce, bytes) or len(nonce) != NONCE_LENGTH:
        raise ValueError("Invalid AES-GCM nonce.")
    if not isinstance(ciphertext, bytes) or len(ciphertext) < 16:
        raise ValueError("Invalid AES-GCM ciphertext.")
    if aad is not None and not isinstance(aad, bytes):
        raise TypeError("AAD must be bytes or None.")

    return AESGCM(key).decrypt(nonce, ciphertext, aad)
