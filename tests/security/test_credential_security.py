import unittest

from cryptography.exceptions import InvalidTag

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
from vaultx.storage import database


class TestCredentialSecurity(VaultTestCase):

    def setUp(self):
        super().setUp()
        self.password = "VaultSecurityPassword123!"
        initialize_vault(self.password)
        self.session = unlock_vault(self.password)

    def tearDown(self):
        if self.session._active:
            self.session.lock()
        super().tearDown()

    def test_sensitive_fields_are_encrypted_at_rest(self):
        values = {
            "service": "SensitiveServiceMarker",
            "username": "SensitiveUsernameMarker",
            "password": "SensitivePasswordMarker",
            "url": "https://sensitive-example.test",
            "category": "SensitiveCategoryMarker",
            "notes": "SensitiveNotesMarker",
        }

        save_credential(
            **values,
            session=self.session,
        )

        record = database.get_all_credentials()[0]
        stored_data = record[1] + record[2] + record[3]

        for value in values.values():
            self.assertNotIn(value.encode("utf-8"), stored_data)

    def test_each_credential_uses_a_unique_nonce(self):
        save_credential(
            "ServiceOne", "user1", "PasswordOne123!",
            self.session,
        )
        save_credential(
            "ServiceTwo", "user2", "PasswordTwo123!",
            self.session,
        )

        records = database.get_all_credentials()
        nonces = [record[2] for record in records]

        self.assertEqual(len(nonces), 2)
        self.assertNotEqual(nonces[0], nonces[1])

    def test_ciphertext_tampering_is_rejected(self):
        credential_id = save_credential(
            "GitHub", "user", "Password123!",
            self.session,
        )

        with database.get_connection() as connection:
            row = connection.execute(
                "SELECT ciphertext FROM credentials WHERE id = ?",
                (credential_id,),
            ).fetchone()

            damaged = row[0][:-1] + bytes([row[0][-1] ^ 1])

            connection.execute(
                "UPDATE credentials SET ciphertext = ? WHERE id = ?",
                (damaged, credential_id),
            )

        with self.assertRaises(InvalidTag):
            get_credential(credential_id, self.session)

    def test_locked_session_rejects_all_credential_operations(self):
        credential_id = save_credential(
            "GitHub", "user", "Password123!",
            self.session,
        )

        self.session.lock()

        with self.assertRaises(PermissionError):
            save_credential(
                "Google", "user", "Password456!",
                self.session,
            )

        with self.assertRaises(PermissionError):
            load_credentials(self.session)

        with self.assertRaises(PermissionError):
            get_credential(credential_id, self.session)

        with self.assertRaises(PermissionError):
            edit_credential(
                credential_id,
                {"password": "NewPassword123!"},
                self.session,
            )

        with self.assertRaises(PermissionError):
            remove_credential(credential_id, self.session)

    def test_credentials_survive_lock_and_unlock(self):
        credential_id = save_credential(
            "GitHub", "user", "Password123!",
            self.session,
        )

        self.session.lock()
        self.session = unlock_vault(self.password)

        credential = get_credential(
            credential_id, self.session
        )

        self.assertNotIn("password", credential["data"])
        self.assertEqual(
            reveal_credential_password(credential_id, self.password, self.session),
            "Password123!",
        )

    def test_listing_never_returns_password(self):
        credential_id = save_credential(
            "GitHub", "user", "Password123!", self.session
        )
        record = get_credential(credential_id, self.session)
        self.assertNotIn("password", record["data"])
        self.assertTrue(record["has_password"])

    def test_reveal_requires_correct_master_password(self):
        credential_id = save_credential(
            "GitHub", "user", "Password123!", self.session
        )
        with self.assertRaises(ValueError):
            reveal_credential_password(credential_id, "WrongPassword!", self.session)
        self.assertEqual(
            reveal_credential_password(credential_id, self.password, self.session),
            "Password123!",
        )

    def test_ciphertext_cannot_be_swapped_between_rows(self):
        first_id = save_credential("First", "u1", "SecretOne!", self.session)
        second_id = save_credential("Second", "u2", "SecretTwo!", self.session)
        with database.get_connection() as connection:
            second = connection.execute(
                "SELECT nonce, ciphertext FROM credentials WHERE id = ?", (second_id,)
            ).fetchone()
            connection.execute(
                "UPDATE credentials SET nonce = ?, ciphertext = ? WHERE id = ?",
                (second[0], second[1], first_id),
            )
        with self.assertRaises(InvalidTag):
            get_credential(first_id, self.session)


if __name__ == "__main__":
    unittest.main()
