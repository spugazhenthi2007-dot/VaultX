
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vaultx.storage import database
from vaultx.core.manager import (
    initialize_vault,
    unlock_vault,
    save_credential,
    load_credentials,
    remove_credential,
    reveal_credential_password,
)


class TestVaultManager(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_vaultx.db"

        self.patcher = patch.object(
            database, "DATABASE_PATH", self.db_path
        )
        self.patcher.start()

        database.initialize_database()

        self.master_password = "VaultXMaster123!"
        initialize_vault(self.master_password)
        self.session = unlock_vault(self.master_password)

    def tearDown(self):
        self.session.lock()
        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_correct_password_unlocks_vault(self):
        self.assertIsNotNone(self.session)

    def test_wrong_password_rejected(self):
        with self.assertRaises(ValueError):
            unlock_vault("WrongPassword123!")

    def test_save_and_load_credential(self):
        credential_id = save_credential(
            "GitHub",
            "pugazh",
            "SecretPassword123!",
            self.session
        )

        credentials = load_credentials(self.session)

        self.assertEqual(len(credentials), 1)
        self.assertEqual(credentials[0]["id"], credential_id)
        self.assertEqual(credentials[0]["data"]["service"], "GitHub")
        self.assertEqual(credentials[0]["data"]["username"], "pugazh")
        self.assertNotIn("password", credentials[0]["data"])
        self.assertEqual(
            reveal_credential_password(credential_id, self.master_password, self.session),
            "SecretPassword123!"
        )

    def test_delete_credential(self):
        credential_id = save_credential(
            "GitHub",
            "pugazh",
            "SecretPassword123!",
            self.session
        )

        self.assertTrue(remove_credential(credential_id, self.session))
        self.assertEqual(load_credentials(self.session), [])

    def test_locked_vault_rejects_access(self):
        self.session.lock()

        with self.assertRaises(PermissionError):
            load_credentials(self.session)


if __name__ == "__main__":
    unittest.main()
