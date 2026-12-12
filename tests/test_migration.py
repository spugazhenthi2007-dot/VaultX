
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vaultx.storage import database
from vaultx.core.authentication import create_master_verifier
from vaultx.core.manager import unlock_vault, load_credentials, reveal_credential_password
from vaultx.crypto.legacy import encrypt_legacy_data
from vaultx.crypto.encryption import encrypt_data
from vaultx.core.authentication import unlock_vault_key
from vaultx.core.manager import reveal_credential_password


class TestLegacyMigration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_vault.db"

        self.path_patcher = patch.object(
            database, "DATABASE_PATH", self.db_path
        )
        self.path_patcher.start()

        database.initialize_database()

        self.password = "MigrationPassword123!"

        verifier = create_master_verifier(self.password)
        database.save_master_verifier(verifier["password_hash"])

    def tearDown(self):
        self.path_patcher.stop()
        self.temp_dir.cleanup()

    def add_legacy_credential(self, service, username, password):
        plaintext = json.dumps({
            "service": service,
            "username": username,
            "password": password,
        })

        encrypted = encrypt_legacy_data(plaintext, self.password)
        return database.add_credential(encrypted)

    def test_successful_migration(self):
        self.add_legacy_credential(
            "GitHub", "pugazh", "secret123"
        )

        session = unlock_vault(self.password)
        credentials = load_credentials(session)

        self.assertEqual(len(credentials), 1)
        self.assertNotIn("password", credentials[0]["data"])
        self.assertEqual(
            reveal_credential_password(credentials[0]["id"], self.password, session),
            "secret123",
        )

        record = database.get_all_credentials()[0]
        self.assertEqual(record[1], b"")

    def test_wrong_password_does_not_migrate(self):
        self.add_legacy_credential(
            "GitHub", "pugazh", "secret123"
        )

        with self.assertRaises(ValueError):
            unlock_vault("WrongPassword123!")

        record = database.get_all_credentials()[0]
        self.assertNotEqual(record[1], b"")

    def test_corrupted_record_rolls_back_migration(self):
        self.add_legacy_credential(
            "GitHub", "pugazh", "secret123"
        )

        encrypted = encrypt_legacy_data("corrupt me", self.password)
        damaged = dict(encrypted)
        damaged["ciphertext"] = (
            damaged["ciphertext"][:-1]
            + bytes([damaged["ciphertext"][-1] ^ 1])
        )
        database.add_credential(damaged)

        before = database.get_all_credentials()

        with self.assertRaises(Exception):
            unlock_vault(self.password)

        after = database.get_all_credentials()

        self.assertEqual(before, after)
        self.assertTrue(all(row[1] for row in after))

    def test_migration_preserves_record_id_and_timestamp(self):
        self.add_legacy_credential(
            "GitHub", "pugazh", "secret123"
        )

        before = database.get_all_credentials()[0]

        session = unlock_vault(self.password)
        after = database.get_all_credentials()[0]

        self.assertEqual(before[0], after[0])
        self.assertEqual(before[4], after[4])
        self.assertEqual(after[1], b"")

        session.lock()

    def test_unbound_dek_record_is_upgraded_to_row_bound_aad(self):
        # Simulate a record written by the first DEK implementation, before
        # row-ID AAD was added to credential encryption.
        from vaultx.core.manager import create_vault_key
        protected = create_vault_key(self.password)
        database.save_protected_dek(protected)
        dek = unlock_vault_key(self.password, protected)
        plaintext = json.dumps({
            "service": "OldVault",
            "username": "legacy-user",
            "password": "legacy-secret",
        })
        old_encrypted = encrypt_data(plaintext.encode("utf-8"), dek)
        credential_id = database.add_credential({
            "salt": b"",
            "nonce": old_encrypted["nonce"],
            "ciphertext": old_encrypted["ciphertext"],
        })

        session = unlock_vault(self.password)
        try:
            row = next(row for row in database.get_all_credentials() if row[0] == credential_id)
            self.assertEqual(row[5], 1)
            self.assertEqual(
                reveal_credential_password(credential_id, self.password, session),
                "legacy-secret",
            )
        finally:
            session.lock()


if __name__ == "__main__":
    unittest.main()
