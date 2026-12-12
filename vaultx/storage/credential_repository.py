"""Credential persistence helpers that bind ciphertext to row identity."""

from vaultx.crypto.encryption import credential_aad, encrypt_data
from vaultx.storage.database import get_connection


def insert_encrypted_credential(plaintext: bytes, dek: bytes) -> int:
    """Allocate a row ID, then encrypt its payload with that ID as AAD."""
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO credentials (salt, nonce, ciphertext, aad_version)
            VALUES (?, ?, ?, 1)
        """, (b"", b"\x00" * 12, b""))
        credential_id = cursor.lastrowid
        if credential_id is None:  # pragma: no cover - SQLite assigns ids
            raise RuntimeError("SQLite did not return a row id for the new credential.")
        encrypted = encrypt_data(plaintext, dek, credential_aad(credential_id))
        connection.execute("""
            UPDATE credentials SET nonce = ?, ciphertext = ? WHERE id = ?
        """, (encrypted["nonce"], encrypted["ciphertext"], credential_id))
        return credential_id


def update_encrypted_credential(
    credential_id: int,
    plaintext: bytes,
    dek: bytes,
) -> bool:
    encrypted = encrypt_data(plaintext, dek, credential_aad(credential_id))
    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE credentials
            SET salt = ?, nonce = ?, ciphertext = ?, aad_version = 1
            WHERE id = ?
        """, (b"", encrypted["nonce"], encrypted["ciphertext"], credential_id))
        return cursor.rowcount == 1


def get_encrypted_credential_by_id(credential_id: int) -> tuple | None:
    """Return one encrypted row without decrypting unrelated credentials."""
    with get_connection() as connection:
        return connection.execute(
            """
            SELECT id, salt, nonce, ciphertext, created_at, aad_version
            FROM credentials WHERE id = ?
            """,
            (credential_id,),
        ).fetchone()
