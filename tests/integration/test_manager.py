import unittest

from tests.helpers import VaultTestCase
from vaultx.core.manager import (
    initialize_vault,
    load_credentials,
    remove_credential,
    reveal_credential_password,
    save_credential,
    unlock_vault,
)


class TestVaultManager(VaultTestCase):

    def setUp(self):
        super().setUp()
        self.master_password = self.MASTER
        initialize_vault(self.master_password)
        self.session = unlock_vault(self.master_password)

    def tearDown(self):
        self.session.lock()
        super().tearDown()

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
