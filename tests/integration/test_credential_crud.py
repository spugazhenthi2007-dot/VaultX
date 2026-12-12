import unittest

from tests.helpers import VaultTestCase
from vaultx.core.manager import (
    edit_credential,
    get_credential,
    initialize_vault,
    load_credentials,
    remove_credential,
    reveal_credential_password,
    save_credential,
    unlock_vault,
)
from vaultx.errors import VaultLockedError


class TestCredentialCRUD(VaultTestCase):

    def setUp(self):
        super().setUp()
        initialize_vault("TestPassword123!")
        self.session = unlock_vault("TestPassword123!")

    def tearDown(self):
        if self.session._active:
            self.session.lock()
        super().tearDown()

    def test_add_and_view(self):
        credential_id = save_credential(
            "GitHub", "pugazh", "secret123", self.session
        )

        credential = get_credential(
            credential_id, self.session
        )

        self.assertEqual(credential["data"]["service"], "GitHub")
        self.assertNotIn("password", credential["data"])
        self.assertEqual(
            reveal_credential_password(credential_id, "TestPassword123!", self.session),
            "secret123",
        )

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

        self.assertIsNone(result)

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
        with self.assertRaises(KeyError):
            edit_credential(9999, {"password": "new"}, self.session)

    def test_delete_credential(self):
        credential_id = save_credential(
            "GitHub", "pugazh", "secret", self.session
        )

        self.assertIsNone(remove_credential(credential_id, self.session))
        self.assertIsNone(
            get_credential(credential_id, self.session)
        )

    def test_locked_session_rejects_operations(self):
        credential_id = save_credential(
            "GitHub", "pugazh", "secret", self.session
        )

        self.session.lock()

        with self.assertRaises(VaultLockedError):
            load_credentials(self.session)

        with self.assertRaises(VaultLockedError):
            edit_credential(
                credential_id, {"password": "new"}, self.session
            )


if __name__ == "__main__":
    unittest.main()
