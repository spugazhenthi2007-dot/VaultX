import sqlite3
import unittest

from tests.helpers import VaultTestCase
from vaultx.core.manager import (
    get_credential,
    initialize_vault,
    remove_credential,
    reveal_credential_password,
    save_credential,
    unlock_vault,
)
from vaultx.errors import InvalidMasterPasswordError
from vaultx.storage import database, vault_store


class TestPhase5StorageSecurity(VaultTestCase):
    def setUp(self):
        super().setUp()
        self.password = "VaultSecurityCanary-2026!"
        initialize_vault(self.password)
        self.session = unlock_vault(self.password)

    def tearDown(self):
        if self.session.is_active:
            self.session.lock()
        super().tearDown()

    def _file_bytes(self) -> bytes:
        values = [self.db_path]
        values.extend(self.db_path.parent.glob(self.db_path.name + "-*"))
        return b"".join(path.read_bytes() for path in values if path.exists())

    def test_regression_no_canary_plaintext_in_database_file(self):
        canaries = [
            "service-canary-5",
            "username-canary-5",
            "https://canary.example.test",
            "notes-canary-5",
            "password-canary-5",
            "tag-canary-5",
        ]
        credential_id = save_credential(
            canaries[0],
            canaries[1],
            canaries[4],
            self.session,
            url=canaries[2],
            notes=canaries[3],
            tags=[canaries[5]],
        )
        stored = self._file_bytes()
        for value in canaries:
            self.assertNotIn(value.encode(), stored)
            self.assertNotIn(value.encode("utf-16-le"), stored)
        from vaultx.core.manager import edit_credential

        edit_credential(credential_id, {"notes": "changed-canary"}, self.session)
        remove_credential(credential_id, self.session)
        with sqlite3.connect(self.db_path) as connection:
            connection.execute("VACUUM")
        stored = self._file_bytes()
        for value in canaries:
            self.assertNotIn(value.encode(), stored)

    def test_regression_deleted_ciphertext_is_securely_removed(self):
        credential_id = save_credential(
            "delete-canary", "user", "password", self.session
        )
        with database.get_connection() as connection:
            row = vault_store.get_row(connection, credential_id)
        old_blobs = (row["meta_ct"], row["secret_ct"])
        remove_credential(credential_id, self.session)
        self.assertNotIn(old_blobs[0], self._file_bytes())
        self.assertNotIn(old_blobs[1], self._file_bytes())

    def test_regression_same_bucket_hides_secret_length(self):
        first = save_credential("one", "u", "a" * 10, self.session)
        second = save_credential("two", "u", "b" * 100, self.session)
        with database.get_connection() as connection:
            first_row = vault_store.get_row(connection, first)
            second_row = vault_store.get_row(connection, second)
        self.assertEqual(
            len(first_row["secret_ct"]),
            len(second_row["secret_ct"]),
        )

    def test_regression_wrong_password_never_reveals(self):
        credential_id = save_credential(
            "reauth", "u", "secret-canary", self.session
        )
        with self.assertRaises(InvalidMasterPasswordError):
            reveal_credential_password(credential_id, "WrongPassword!", self.session)
        self.assertNotIn(
            "secret-canary",
            repr(get_credential(credential_id, self.session)),
        )


if __name__ == "__main__":
    unittest.main()
