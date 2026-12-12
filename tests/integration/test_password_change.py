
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
    reveal_credential_password,
)
from vaultx.core.password_management import change_master_password


class TestMasterPasswordChange(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "password_change.db"

        self.patcher = patch.object(
            database, "DATABASE_PATH", self.db_path
        )
        self.patcher.start()

        self.old_password = "OriginalPassword123!"
        self.new_password = "NewSecurePassword456!"

        initialize_vault(self.old_password)
        self.session = unlock_vault(self.old_password)

    def tearDown(self):
        if self.session._active:
            self.session.lock()

        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_successful_password_change(self):
        original_dek = self.session._get_key()

        credential_id = save_credential(
            "GitHub",
            "pugazh",
            "SecretPassword123!",
            self.session,
        )

        self.assertTrue(
            change_master_password(
                self.old_password,
                self.new_password,
            )
        )

        new_session = unlock_vault(self.new_password)

        try:
            self.assertEqual(new_session._get_key(), original_dek)

            credentials = load_credentials(new_session)

            self.assertEqual(len(credentials), 1)
            self.assertEqual(credentials[0]["id"], credential_id)
            self.assertNotIn("password", credentials[0]["data"])
            self.assertEqual(
                reveal_credential_password(credential_id, self.new_password, new_session),
                "SecretPassword123!",
            )
        finally:
            new_session.lock()

    def test_old_password_no_longer_unlocks_vault(self):
        change_master_password(
            self.old_password,
            self.new_password,
        )

        with self.assertRaises(ValueError):
            unlock_vault(self.old_password)

    def test_wrong_current_password_is_rejected(self):
        before = database.get_protected_dek()

        with self.assertRaises(ValueError):
            change_master_password(
                "IncorrectPassword123!",
                self.new_password,
            )

        self.assertEqual(database.get_protected_dek(), before)

    def test_empty_new_password_is_rejected(self):
        before = database.get_protected_dek()

        with self.assertRaises(ValueError):
            change_master_password(self.old_password, "")

        self.assertEqual(database.get_protected_dek(), before)

    def test_same_password_is_rejected(self):
        before = database.get_protected_dek()

        with self.assertRaises(ValueError):
            change_master_password(
                self.old_password,
                self.old_password,
            )

        self.assertEqual(database.get_protected_dek(), before)

    def test_new_key_wrapper_uses_fresh_salt_and_nonce(self):
        before = database.get_protected_dek()

        change_master_password(
            self.old_password,
            self.new_password,
        )

        after = database.get_protected_dek()

        self.assertNotEqual(before["salt"], after["salt"])
        self.assertNotEqual(before["nonce"], after["nonce"])
        self.assertNotEqual(
            before["wrapped_dek"],
            after["wrapped_dek"],
        )

    def test_rewrap_failure_preserves_original_key(self):
        before = database.get_protected_dek()

        with patch(
            "vaultx.core.password_management.rewrap_dek",
            side_effect=RuntimeError("Simulated failure"),
        ):
            with self.assertRaises(RuntimeError):
                change_master_password(
                    self.old_password,
                    self.new_password,
                )

        self.assertEqual(database.get_protected_dek(), before)

    def test_missing_dek_is_rejected(self):
        with database.get_connection() as connection:
            connection.execute("DELETE FROM vault_key WHERE id = 1")

        with self.assertRaises(RuntimeError):
            change_master_password(
                self.old_password,
                self.new_password,
            )


if __name__ == "__main__":
    unittest.main()
