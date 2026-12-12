import unittest
from unittest.mock import patch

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
from vaultx.crypto.record_crypto import SECRET_PURPOSE
from vaultx.errors import (
    InvalidMasterPasswordError,
    VaultIntegrityError,
    VaultLockedError,
)
from vaultx.storage import database, vault_store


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

    def _rows(self):
        with database.get_connection() as connection:
            return vault_store.list_rows(connection)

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

        row = self._rows()[0]
        stored_data = (
            row["meta_nonce"] + row["meta_ct"]
            + row["secret_nonce"] + row["secret_ct"]
        )

        for value in values.values():
            self.assertNotIn(value.encode("utf-8"), stored_data)

    def test_each_credential_uses_unique_nonces(self):
        save_credential(
            "ServiceOne", "user1", "PasswordOne123!",
            self.session,
        )
        save_credential(
            "ServiceTwo", "user2", "PasswordTwo123!",
            self.session,
        )

        rows = self._rows()
        self.assertEqual(len({row["meta_nonce"] for row in rows}), 2)
        self.assertEqual(len({row["secret_nonce"] for row in rows}), 2)

    def test_ciphertext_tampering_is_rejected(self):
        credential_id = save_credential(
            "GitHub", "user", "Password123!",
            self.session,
        )

        with database.transaction() as connection:
            row = vault_store.get_row(connection, credential_id)
            damaged = row["meta_ct"][:-1] + bytes(
                [row["meta_ct"][-1] ^ 1]
            )
            connection.execute(
                "UPDATE records SET meta_ct = ? WHERE id = ?",
                (damaged, credential_id),
            )

        with self.assertRaises(VaultIntegrityError):
            get_credential(credential_id, self.session)

    def test_ciphertext_cannot_be_swapped_between_rows(self):
        first_id = save_credential("First", "u1", "SecretOne!", self.session)
        second_id = save_credential("Second", "u2", "SecretTwo!", self.session)
        with database.get_connection() as connection:
            second = vault_store.get_row(connection, second_id)
        with database.transaction() as connection:
            connection.execute(
                "UPDATE records SET meta_nonce = ?, meta_ct = ? WHERE id = ?",
                (second["meta_nonce"], second["meta_ct"], first_id),
            )
        with self.assertRaises(VaultIntegrityError):
            get_credential(first_id, self.session)

    def test_locked_session_rejects_all_credential_operations(self):
        credential_id = save_credential(
            "GitHub", "user", "Password123!",
            self.session,
        )

        self.session.lock()

        with self.assertRaises(VaultLockedError):
            save_credential(
                "Google", "user", "Password456!",
                self.session,
            )

        with self.assertRaises(VaultLockedError):
            load_credentials(self.session)

        with self.assertRaises(VaultLockedError):
            get_credential(credential_id, self.session)

        with self.assertRaises(VaultLockedError):
            edit_credential(
                credential_id,
                {"password": "NewPassword123!"},
                self.session,
            )

        with self.assertRaises(VaultLockedError):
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
        self.assertNotIn("notes", record["data"])
        self.assertTrue(record["has_password"])

    def test_listing_never_opens_secret_blobs(self):
        save_credential(
            "GitHub", "user", "Password123!", self.session
        )
        import vaultx.core.manager as manager_module

        original = manager_module.open_sealed

        def guarded(*args, **kwargs):
            if args[3] == SECRET_PURPOSE:
                raise AssertionError("secret tier was decrypted")
            return original(*args, **kwargs)

        with patch.object(manager_module, "open_sealed", side_effect=guarded):
            self.assertEqual(len(load_credentials(self.session)), 1)

    def test_reveal_requires_correct_master_password(self):
        credential_id = save_credential(
            "GitHub", "user", "Password123!", self.session
        )
        with self.assertRaises(InvalidMasterPasswordError):
            reveal_credential_password(credential_id, "WrongPassword!", self.session)
        self.assertEqual(
            reveal_credential_password(credential_id, self.password, self.session),
            "Password123!",
        )


if __name__ == "__main__":
    unittest.main()
