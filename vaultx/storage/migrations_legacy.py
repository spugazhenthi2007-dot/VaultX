"""Legacy (pre-DEK and unbound-DEK) rows upgrade to the v1 DEK format."""

from __future__ import annotations

import json
import sqlite3

from vaultx.crypto.encryption import credential_aad, decrypt_data, encrypt_data
from vaultx.crypto.legacy import decrypt_legacy_data


def _table_exists(connection: sqlite3.Connection, name: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def upgrade_rows_to_v1(
    connection: sqlite3.Connection,
    master_password: str,
    dek: bytes,
) -> int:
    """Upgrade every legacy or unbound row to the v1 row-bound AAD format."""
    if not _table_exists(connection, "credentials"):
        return 0

    columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(credentials)"
        ).fetchall()
    }
    if "aad_version" not in columns:
        connection.execute(
            "ALTER TABLE credentials ADD COLUMN aad_version "
            "INTEGER NOT NULL DEFAULT 0"
        )

    rows = connection.execute(
        """
        SELECT id, salt, nonce, ciphertext, created_at, aad_version
        FROM credentials ORDER BY id
        """
    ).fetchall()

    migrated = 0
    for credential_id, salt, nonce, ciphertext, _created_at, aad_version in rows:
        if aad_version == 1:
            continue

        encrypted = {"salt": salt, "nonce": nonce, "ciphertext": ciphertext}
        if salt:
            plaintext = decrypt_legacy_data(encrypted, master_password)
        elif aad_version == 0:
            plaintext = decrypt_data(
                {"nonce": nonce, "ciphertext": ciphertext}, dek
            ).decode("utf-8")
        else:
            raise ValueError("Unsupported credential encryption version.")

        decoded = json.loads(plaintext)
        if not isinstance(decoded, dict):
            raise ValueError("Invalid legacy credential payload.")

        replacement = encrypt_data(
            plaintext.encode("utf-8"),
            dek,
            credential_aad(credential_id),
        )
        connection.execute(
            """
            UPDATE credentials
            SET salt = ?, nonce = ?, ciphertext = ?, aad_version = 1
            WHERE id = ?
            """,
            (
                b"",
                replacement["nonce"],
                replacement["ciphertext"],
                credential_id,
            ),
        )
        migrated += 1
    return migrated
