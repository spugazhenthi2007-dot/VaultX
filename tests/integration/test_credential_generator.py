
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vaultx.storage import database
from vaultx.core.credential import Credential
from vaultx.core.manager import (
    initialize_vault,
    unlock_vault,
    save_credential,
    get_credential,
    edit_credential,
    reveal_credential_password,
)


class TestCredentialGeneratorIntegration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "generator.db"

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

    def test_generated_password_is_saved_encrypted(self):
        credential = Credential.with_generated_password(
            "GitHub",
            username="pugazh",
            length=24,
        )

        credential_id = save_credential(
            credential,
            session=self.session,
        )

        loaded = get_credential(credential_id, self.session)

        self.assertNotIn("password", loaded["data"])
        self.assertEqual(
            reveal_credential_password(credential_id, "TestPassword123!", self.session),
            credential.password,
        )

        record = database.get_all_credentials()[0]

        self.assertEqual(record[1], b"")
        self.assertNotIn(
            credential.password.encode("utf-8"),
            record[3],
        )

    def test_regenerated_password_updates_saved_credential(self):
        credential = Credential(
            service="GitHub",
            username="pugazh",
            password="OldPassword123!",
        )

        credential_id = save_credential(
            credential,
            session=self.session,
        )

        original = get_credential(credential_id, self.session)

        updated_data = dict(original["data"])
        updated_data["password"] = reveal_credential_password(
            credential_id, "TestPassword123!", self.session
        )
        updated = Credential.from_dict(updated_data)
        new_password = updated.regenerate_password(length=28)

        self.assertTrue(
            edit_credential(
                credential_id,
                updated,
                self.session,
            )
        )

        loaded = get_credential(credential_id, self.session)

        self.assertNotIn("password", loaded["data"])
        self.assertEqual(
            reveal_credential_password(credential_id, "TestPassword123!", self.session),
            new_password,
        )
        self.assertEqual(loaded["id"], credential_id)


if __name__ == "__main__":
    unittest.main()
