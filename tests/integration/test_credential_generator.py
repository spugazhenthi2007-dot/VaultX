import unittest

from tests.helpers import VaultTestCase
from vaultx.core.credential import Credential
from vaultx.core.manager import (
    edit_credential,
    get_credential,
    initialize_vault,
    reveal_credential_password,
    save_credential,
    unlock_vault,
)
from vaultx.storage import database


class TestCredentialGeneratorIntegration(VaultTestCase):

    def setUp(self):
        super().setUp()
        initialize_vault("TestPassword123!")
        self.session = unlock_vault("TestPassword123!")

    def tearDown(self):
        self.session.lock()
        super().tearDown()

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
