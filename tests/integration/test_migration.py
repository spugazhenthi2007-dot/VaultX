import unittest
from pathlib import Path
from unittest.mock import patch

from tests.helpers import VaultTestCase, write_v1_vault
from vaultx.core.manager import (
    initialize_vault,
    load_credentials,
    reveal_credential_password,
    unlock_vault,
    vault_state,
)
from vaultx.errors import InvalidMasterPasswordError, VaultIntegrityError
from vaultx.storage import database


def _format() -> str:
    with database.get_connection() as connection:
        return database.detect_format(connection)


class TestLegacyMigration(VaultTestCase):

    def setUp(self):
        super().setUp()
        self.password = "MigrationPassword123!"

    def _backups(self):
        return list(
            Path(self.temp_dir.name).glob(
                f"{self.db_path.name}.pre-v2-*.bak"
            )
        )

    def test_successful_migration(self):
        write_v1_vault(
            self.password,
            [
                {
                    "service": "GitHub",
                    "username": "pugazh",
                    "password": "secret123",
                    "notes": "legacy note",
                }
            ],
        )
        self.assertEqual(_format(), "v1")

        session = unlock_vault(self.password)
        try:
            self.assertEqual(_format(), "v2")
            credentials = load_credentials(session)
            self.assertEqual(len(credentials), 1)
            self.assertNotIn("password", credentials[0]["data"])
            self.assertTrue(credentials[0]["data"]["has_notes"])
            self.assertEqual(
                reveal_credential_password(
                    credentials[0]["id"], self.password, session
                ),
                "secret123",
            )
        finally:
            session.lock()

        self.assertEqual(len(self._backups()), 1)

    def test_wrong_password_does_not_migrate(self):
        write_v1_vault(
            self.password,
            [{"service": "GitHub", "username": "u", "password": "s"}],
        )

        with self.assertRaises(InvalidMasterPasswordError):
            unlock_vault("WrongPassword123!")

        self.assertEqual(_format(), "v1")
        self.assertEqual(self._backups(), [])

    def test_corrupted_record_rolls_back_migration(self):
        write_v1_vault(
            self.password,
            [
                {"service": "Good", "username": "u", "password": "one"},
                {"service": "Bad", "username": "u", "password": "two"},
            ],
        )
        with database.get_connection() as connection:
            row = connection.execute(
                "SELECT ciphertext FROM credentials WHERE id = 2"
            ).fetchone()
            damaged = row[0][:-1] + bytes([row[0][-1] ^ 1])
            connection.execute(
                "UPDATE credentials SET ciphertext = ? WHERE id = 2",
                (damaged,),
            )

        with self.assertRaises(VaultIntegrityError):
            unlock_vault(self.password)

        self.assertEqual(_format(), "v1")
        with database.get_connection() as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM credentials"
            ).fetchone()[0]
        self.assertEqual(count, 2)
        self.assertEqual(len(self._backups()), 1)

    def test_migration_preserves_record_id_and_timestamp(self):
        write_v1_vault(
            self.password,
            [{"service": "GitHub", "username": "u", "password": "s"}],
        )
        with database.get_connection() as connection:
            before = connection.execute(
                "SELECT id, created_at FROM credentials"
            ).fetchone()

        session = unlock_vault(self.password)
        try:
            record = load_credentials(session)[0]
            self.assertEqual(record["id"], before[0])
            self.assertEqual(record["created_at"], before[1])
        finally:
            session.lock()

    def test_unbound_dek_record_is_upgraded(self):
        write_v1_vault(
            self.password,
            [{"service": "OldVault", "username": "u", "password": "legacy"}],
            unbound_rows=True,
        )

        session = unlock_vault(self.password)
        try:
            credentials = load_credentials(session)
            self.assertEqual(credentials[0]["data"]["service"], "OldVault")
            self.assertEqual(
                reveal_credential_password(
                    credentials[0]["id"], self.password, session
                ),
                "legacy",
            )
        finally:
            session.lock()

    def test_pre_dek_legacy_record_is_upgraded(self):
        write_v1_vault(
            self.password,
            [{"service": "Ancient", "username": "u", "password": "old"}],
            verifier_only=True,
        )

        session = unlock_vault(self.password)
        try:
            credentials = load_credentials(session)
            self.assertEqual(credentials[0]["data"]["service"], "Ancient")
            self.assertEqual(
                reveal_credential_password(
                    credentials[0]["id"], self.password, session
                ),
                "old",
            )
        finally:
            session.lock()

    def test_non_ascii_password_migrates(self):
        password = "p\u00e4ssw\u00f6rd-\u03a9-123!"
        write_v1_vault(
            password,
            [{"service": "Mail", "username": "u", "password": "secret"}],
        )
        session = unlock_vault(password)
        try:
            credentials = load_credentials(session)
            self.assertEqual(
                reveal_credential_password(
                    credentials[0]["id"], password, session
                ),
                "secret",
            )
        finally:
            session.lock()

    def test_verification_failure_rolls_back(self):
        write_v1_vault(
            self.password,
            [{"service": "Mail", "username": "u", "password": "secret"}],
        )
        with patch(
            "vaultx.storage.migrations._verify_migrated_rows",
            side_effect=VaultIntegrityError("simulated"),
        ), self.assertRaises(VaultIntegrityError):
            unlock_vault(self.password)

        self.assertEqual(_format(), "v1")
        self.assertEqual(len(self._backups()), 1)

    def test_already_v2_vault_is_unchanged(self):
        initialize_vault(self.password)
        first = unlock_vault(self.password)
        first.lock()
        second = unlock_vault(self.password)
        second.lock()
        self.assertEqual(vault_state(), "ready")
        self.assertEqual(self._backups(), [])


if __name__ == "__main__":
    unittest.main()
