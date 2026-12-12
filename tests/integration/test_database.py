import unittest

from tests.helpers import VaultTestCase
from vaultx.storage import database


class TestDatabase(VaultTestCase):

    def setUp(self):
        super().setUp()
        database.initialize_database()

    def test_add_and_retrieve_credential(self):
        encrypted = {
            "salt": b"test_salt",
            "nonce": b"test_nonce",
            "ciphertext": b"test_ciphertext"
        }

        credential_id = database.add_credential(encrypted)
        records = database.get_all_credentials()

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][0], credential_id)
        self.assertEqual(records[0][1], encrypted["salt"])
        self.assertEqual(records[0][2], encrypted["nonce"])
        self.assertEqual(records[0][3], encrypted["ciphertext"])

    def test_delete_credential(self):
        encrypted = {
            "salt": b"salt",
            "nonce": b"nonce",
            "ciphertext": b"ciphertext"
        }

        credential_id = database.add_credential(encrypted)

        self.assertTrue(database.delete_credential(credential_id))
        self.assertEqual(database.get_all_credentials(), [])

    def test_delete_nonexistent_credential(self):
        self.assertFalse(database.delete_credential(999))


if __name__ == "__main__":
    unittest.main()
