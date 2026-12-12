"""Shared test helpers for VaultX."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vaultx.core.authentication import create_master_verifier
from vaultx.crypto import kdf
from vaultx.crypto.encryption import credential_aad, encrypt_data
from vaultx.crypto.kdf import KdfParams
from vaultx.crypto.key_manager import create_protected_dek, unlock_dek
from vaultx.crypto.legacy import encrypt_legacy_data
from vaultx.storage import database

FAST_KDF_PARAMS = KdfParams(time_cost=1, memory_kib=64, parallelism=1)
V1_KDF_PARAMS = KdfParams(time_cost=3, memory_kib=65536, parallelism=4)


class VaultTestCase(unittest.TestCase):
    """Base case that isolates each test in a temporary vault database."""

    MASTER = "Correct-Horse-Battery-Staple-42!"

    def setUp(self) -> None:
        """Create a temporary directory, patch the database path and KDF costs."""
        super().setUp()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"
        self._path_patcher = patch.object(database, "DATABASE_PATH", self.db_path)
        self._path_patcher.start()
        self.assertEqual(
            Path(database.DATABASE_PATH).resolve().parent,
            self.db_path.resolve().parent,
        )
        self._kdf_patcher = patch.object(
            kdf, "DEFAULT_PARAMS", FAST_KDF_PARAMS
        )
        self._kdf_patcher.start()

    def tearDown(self) -> None:
        """Stop the patches and remove the temporary directory."""
        self._kdf_patcher.stop()
        self._path_patcher.stop()
        self.temp_dir.cleanup()
        super().tearDown()


def _create_v1_tables(connection) -> None:
    connection.execute(
        """
        CREATE TABLE credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            salt BLOB NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            created_at TEXT NOT NULL,
            aad_version INTEGER NOT NULL DEFAULT 1
        )
        """
    )


def write_v1_vault(
    master_password: str,
    records: list[dict],
    *,
    verifier_only: bool = False,
    unbound_rows: bool = False,
) -> None:
    """Write a synthetic v1 vault used by migration tests.

    ``records`` are plaintext credential dictionaries. The first row id is 1.
    """
    database.initialize_database()
    with database.get_connection() as connection:
        _create_v1_tables(connection)

        if verifier_only:
            verifier = create_master_verifier(master_password)
            connection.execute(
                "CREATE TABLE vault_auth (id INTEGER PRIMARY KEY CHECK (id = 1),"
                " password_hash TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT INTO vault_auth (id, password_hash) VALUES (1, ?)",
                (verifier["password_hash"],),
            )
            dek = None
        else:
            with patch.object(kdf, "DEFAULT_PARAMS", V1_KDF_PARAMS):
                protected = create_protected_dek(master_password)
                dek = unlock_dek(master_password, protected)
            connection.execute(
                "CREATE TABLE vault_key (id INTEGER PRIMARY KEY CHECK (id = 1),"
                " version INTEGER NOT NULL, salt BLOB NOT NULL,"
                " nonce BLOB NOT NULL, wrapped_dek BLOB NOT NULL)"
            )
            connection.execute(
                "INSERT INTO vault_key (id, version, salt, nonce, wrapped_dek)"
                " VALUES (1, ?, ?, ?, ?)",
                (
                    protected["version"],
                    protected["salt"],
                    protected["nonce"],
                    protected["wrapped_dek"],
                ),
            )

        for index, data in enumerate(records, start=1):
            plaintext = json.dumps(data)
            if verifier_only:
                encrypted = encrypt_legacy_data(plaintext, master_password)
                salt = encrypted["salt"]
                nonce = encrypted["nonce"]
                ciphertext = encrypted["ciphertext"]
                aad_version = 0
            elif unbound_rows:
                encrypted = encrypt_data(plaintext.encode("utf-8"), dek)
                salt = b""
                nonce = encrypted["nonce"]
                ciphertext = encrypted["ciphertext"]
                aad_version = 0
            else:
                encrypted = encrypt_data(
                    plaintext.encode("utf-8"), dek, credential_aad(index)
                )
                salt = b""
                nonce = encrypted["nonce"]
                ciphertext = encrypted["ciphertext"]
                aad_version = 1

            connection.execute(
                """
                INSERT INTO credentials
                    (id, salt, nonce, ciphertext, created_at, aad_version)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    index,
                    salt,
                    nonce,
                    ciphertext,
                    f"2026-01-0{index}T00:00:00+00:00",
                    aad_version,
                ),
            )
