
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
    get_credential,
    edit_credential,
    remove_credential,
    reveal_credential_password,
)


class TestCredentialCRUD(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "crud.db"

        self.patcher = patch.object(
            database, "DATABASE_PATH", self.db_path
        )
        self.patcher.start()

        initialize_vault("TestPassword123!")
        self.session = unlock_vault("TestPassword123!")

    def tearDown(self):
        self.session.lock()
        self.patcher.stop()
        self.temp_dir.cleanup()

    def test_add_and_view(self):
        credential_id = save_credential(
            "GitHub", "pugazh", "secret123", self.session
        )

        credential = get_credential(
            credential_id, self.session
        )

        self.assertEqual(credential["data"]["service"], "GitHub")
        self.assertNotIn("password", credential["data"])
        self.assertEqual(reveal_credential_password(credential_id, "TestPassword123!", self.session), "secret123")

    def test_edit_credential(self):
        credential_id = save_credential(
            "GitHub", "pugazh", "old-password", self.session
        )

        result = edit_credential(
            credential_id,
            {
                "password": "new-password",
                "category": "Development",
            },
            self.session,
        )

        self.assertTrue(result)

        credential = get_credential(credential_id, self.session)

        self.assertNotIn("password", credential["data"])
        self.assertEqual(
            reveal_credential_password(credential_id, "TestPassword123!", self.session),
            "new-password",
        )
        self.assertEqual(
            credential["data"]["category"], "Development"
        )

    def test_edit_preserves_creation_date(self):
        credential_id = save_credential(
            "GitHub", "pugazh", "secret", self.session
        )

        before = get_credential(credential_id, self.session)

        edit_credential(
            credential_id,
            {"username": "new-user"},
            self.session,
        )

        after = get_credential(credential_id, self.session)

        self.assertEqual(before["id"], after["id"])
        self.assertEqual(
            before["created_at"], after["created_at"]
        )

    def test_edit_nonexistent_credential(self):
        result = edit_credential(
            9999, {"password": "new"}, self.session
        )
        self.assertFalse(result)

    def test_delete_credential(self):
        credential_id = save_credential(
            "GitHub", "pugazh", "secret", self.session
        )

        self.assertTrue(
            remove_credential(credential_id, self.session)
        )
        self.assertIsNone(
            get_credential(credential_id, self.session)
        )

    def test_locked_session_rejects_operations(self):
        credential_id = save_credential(
            "GitHub", "pugazh", "secret", self.session
        )

        self.session.lock()

        with self.assertRaises(PermissionError):
            load_credentials(self.session)

        with self.assertRaises(PermissionError):
            edit_credential(
                credential_id, {"password": "new"}, self.session
            )


if __name__ == "__main__":
    unittest.main()
