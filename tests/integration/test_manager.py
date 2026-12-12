import unittest
from unittest.mock import patch

from tests.helpers import VaultTestCase, write_v1_vault
from vaultx.core.credential import Credential
from vaultx.core.manager import (
    VaultSession,
    edit_credential,
    get_credential,
    initialize_vault,
    load_credentials,
    remove_credential,
    reveal_credential_password,
    reveal_credential_secrets,
    save_credential,
    save_credentials_bulk,
    store_credential,
    unlock_vault,
    vault_state,
)
from vaultx.crypto.record_crypto import SECRET_PURPOSE
from vaultx.errors import (
    InvalidMasterPasswordError,
    VaultIntegrityError,
    VaultLockedError,
)
from vaultx.storage import database, vault_store


class TestVaultManager(VaultTestCase):

    def setUp(self):
        super().setUp()
        self.master_password = self.MASTER
        self.recovery_key = initialize_vault(self.master_password)
        self.session = unlock_vault(self.master_password)

    def tearDown(self):
        if self.session._active:
            self.session.lock()
        super().tearDown()

    def _rows(self):
        with database.get_connection() as connection:
            return vault_store.list_rows(connection)

    def test_vault_state(self):
        self.session.lock()
        self.assertEqual(vault_state(), "ready")

    def test_vault_state_before_initialization(self):
        self.session.lock()
        self.db_path.unlink()
        self.assertEqual(vault_state(), "none")

    def test_vault_state_needs_migration(self):
        self.session.lock()
        self.db_path.unlink()
        write_v1_vault(self.master_password, [])
        self.assertEqual(vault_state(), "needs_migration")

    def test_initialize_returns_recovery_key_once(self):
        self.assertIsNotNone(self.recovery_key)
        self.assertEqual(len(self.recovery_key.split("-")), 11)

    def test_initialize_twice_rejected(self):
        with self.assertRaises(RuntimeError):
            initialize_vault(self.master_password)

    def test_correct_password_unlocks_vault(self):
        self.assertIsInstance(self.session, VaultSession)
        self.assertTrue(self.session.is_active)

    def test_wrong_password_rejected(self):
        with self.assertRaises(InvalidMasterPasswordError):
            unlock_vault("WrongPassword123!")

    def test_session_locking_zeroes_keys(self):
        self.session.lock()
        self.assertFalse(self.session.is_active)
        with self.assertRaises(VaultLockedError):
            self.session._get_key()
        self.session.lock()

    def test_save_and_load_credential(self):
        credential_id = save_credential(
            "GitHub",
            "pugazh",
            "SecretPassword123!",
            self.session,
        )

        credentials = load_credentials(self.session)

        self.assertEqual(len(credentials), 1)
        self.assertEqual(credentials[0]["id"], credential_id)
        self.assertEqual(credentials[0]["data"]["service"], "GitHub")
        self.assertEqual(credentials[0]["data"]["username"], "pugazh")
        self.assertNotIn("password", credentials[0]["data"])
        self.assertNotIn("notes", credentials[0]["data"])
        self.assertTrue(credentials[0]["has_password"])
        self.assertEqual(
            reveal_credential_password(
                credential_id, self.master_password, self.session
            ),
            "SecretPassword123!",
        )

    def test_store_credential_accepts_object(self):
        credential = Credential(
            service="GitHub",
            username="user",
            password="Secret123!",
            tags=["Code"],
        )
        credential_id = store_credential(credential, self.session)
        loaded = get_credential(credential_id, self.session)
        self.assertEqual(loaded["data"]["tags"], ["Code"])

    def test_get_missing_credential_returns_none(self):
        self.assertIsNone(get_credential(9999, self.session))

    def test_invalid_credential_id_rejected(self):
        for value in (0, -1, True, "1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                get_credential(value, self.session)

    def test_list_never_decrypts_secret(self):
        save_credential("GitHub", "user", "Secret123!", self.session)
        original = __import__(
            "vaultx.core.manager", fromlist=["open_sealed"]
        ).open_sealed

        def guarded(*args, **kwargs):
            purpose = args[3]
            if purpose == SECRET_PURPOSE:
                raise AssertionError("secret blob was opened")
            return original(*args, **kwargs)

        with patch("vaultx.core.manager.open_sealed", side_effect=guarded):
            credentials = load_credentials(self.session)
        self.assertEqual(len(credentials), 1)

    def test_reveal_requires_correct_password(self):
        credential_id = save_credential(
            "GitHub", "user", "Secret123!", self.session
        )
        with self.assertRaises(InvalidMasterPasswordError):
            reveal_credential_password(
                credential_id, "WrongPassword!", self.session
            )

    def test_reveal_secrets_returns_all_fields(self):
        credential_id = store_credential(
            Credential(
                service="GitHub",
                password="Secret123!",
                notes="private",
            ),
            self.session,
        )
        secrets = reveal_credential_secrets(
            credential_id, self.master_password, self.session
        )
        self.assertEqual(secrets["password"], "Secret123!")
        self.assertEqual(secrets["notes"], "private")
        self.assertIsNone(secrets["totp"])
        self.assertEqual(secrets["password_history"], [])

    def test_edit_meta_only_preserves_secret_blobs(self):
        credential_id = save_credential(
            "GitHub", "user", "Secret123!", self.session
        )
        before = self._rows()[0]

        edit_credential(
            credential_id, {"category": "Development"}, self.session
        )

        after = self._rows()[0]
        self.assertEqual(before["secret_nonce"], after["secret_nonce"])
        self.assertEqual(before["secret_ct"], after["secret_ct"])
        self.assertNotEqual(before["meta_ct"], after["meta_ct"])
        self.assertEqual(
            get_credential(credential_id, self.session)["data"]["category"],
            "Development",
        )

    def test_edit_password_records_history(self):
        credential_id = save_credential(
            "GitHub", "user", "password-0", self.session
        )
        for index in range(1, 8):
            edit_credential(
                credential_id,
                {"password": f"password-{index}"},
                self.session,
            )

        secrets = reveal_credential_secrets(
            credential_id, self.master_password, self.session
        )
        self.assertEqual(secrets["password"], "password-7")
        self.assertEqual(len(secrets["password_history"]), 5)
        self.assertEqual(
            [entry["password"] for entry in secrets["password_history"]],
            ["password-2", "password-3", "password-4", "password-5", "password-6"],
        )

    def test_edit_notes_updates_has_notes(self):
        credential_id = save_credential(
            "GitHub", "user", "Secret123!", self.session
        )
        self.assertFalse(
            get_credential(credential_id, self.session)["data"]["has_notes"]
        )

        edit_credential(credential_id, {"notes": "private note"}, self.session)
        self.assertTrue(
            get_credential(credential_id, self.session)["data"]["has_notes"]
        )

        edit_credential(credential_id, {"notes": None}, self.session)
        self.assertFalse(
            get_credential(credential_id, self.session)["data"]["has_notes"]
        )

    def test_edit_unknown_field_rejected(self):
        credential_id = save_credential(
            "GitHub", "user", "Secret123!", self.session
        )
        with self.assertRaises(ValueError):
            edit_credential(
                credential_id, {"unsupported": "value"}, self.session
            )

    def test_edit_missing_credential_rejected(self):
        with self.assertRaises(KeyError):
            edit_credential(9999, {"category": "x"}, self.session)

    def test_remove_credential(self):
        credential_id = save_credential(
            "GitHub", "user", "Secret123!", self.session
        )
        remove_credential(credential_id, self.session)
        self.assertEqual(load_credentials(self.session), [])

    def test_remove_missing_credential_rejected(self):
        with self.assertRaises(KeyError):
            remove_credential(9999, self.session)

    def test_bulk_save_is_atomic(self):
        with self.assertRaises(ValueError):
            save_credentials_bulk(
                [
                    Credential(service="One", password="secret-one"),
                    {"service": "", "password": ""},
                ],
                self.session,
            )
        self.assertEqual(load_credentials(self.session), [])

    def test_bulk_save_stores_all(self):
        ids = save_credentials_bulk(
            [
                Credential(service="One", password="secret-one"),
                Credential(service="Two", password="secret-two"),
            ],
            self.session,
        )
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(load_credentials(self.session)), 2)

    def test_deleted_row_breaks_integrity(self):
        save_credential("GitHub", "user", "Secret123!", self.session)
        with database.transaction() as connection:
            connection.execute("DELETE FROM records")
        with self.assertRaises(VaultIntegrityError):
            load_credentials(self.session)

    def test_swapped_rows_break_integrity(self):
        first = save_credential("First", "u1", "SecretOne!", self.session)
        second = save_credential("Second", "u2", "SecretTwo!", self.session)
        with database.get_connection() as connection:
            second_row = vault_store.get_row(connection, second)
        with database.transaction() as connection:
            connection.execute(
                "UPDATE records SET meta_nonce = ?, meta_ct = ? WHERE id = ?",
                (second_row["meta_nonce"], second_row["meta_ct"], first),
            )
        with self.assertRaises(VaultIntegrityError):
            load_credentials(self.session)

    def test_modified_counter_breaks_integrity(self):
        save_credential("GitHub", "user", "Secret123!", self.session)
        with database.transaction() as connection:
            connection.execute(
                "UPDATE vault_meta SET write_counter = write_counter + 1 WHERE id = 1"
            )
        with self.assertRaises(VaultIntegrityError):
            load_credentials(self.session)

    def test_restored_old_row_breaks_integrity(self):
        first = save_credential("First", "u1", "SecretOne!", self.session)
        old = self._rows()[0]
        edit_credential(first, {"category": "changed"}, self.session)
        with database.transaction() as connection:
            vault_store.update_row(
                connection,
                first,
                {
                    "meta_nonce": old["meta_nonce"],
                    "meta_ct": old["meta_ct"],
                    "secret_nonce": old["secret_nonce"],
                    "secret_ct": old["secret_ct"],
                },
            )
        with self.assertRaises(VaultIntegrityError):
            load_credentials(self.session)

    def test_two_sessions_do_not_corrupt_each_other(self):
        second_session = unlock_vault(self.master_password)
        try:
            save_credential("First", "u1", "SecretOne!", self.session)
            save_credential("Second", "u2", "SecretTwo!", second_session)
            self.assertEqual(len(load_credentials(self.session)), 2)
        finally:
            second_session.lock()

    def test_locked_vault_rejects_access(self):
        credential_id = save_credential(
            "GitHub", "user", "Secret123!", self.session
        )
        self.session.lock()

        with self.assertRaises(VaultLockedError):
            load_credentials(self.session)
        with self.assertRaises(VaultLockedError):
            save_credential("Google", "user", "Secret456!", self.session)
        with self.assertRaises(VaultLockedError):
            get_credential(credential_id, self.session)
        with self.assertRaises(VaultLockedError):
            edit_credential(credential_id, {"category": "x"}, self.session)
        with self.assertRaises(VaultLockedError):
            remove_credential(credential_id, self.session)
        with self.assertRaises(VaultLockedError):
            reveal_credential_password(
                credential_id, self.master_password, self.session
            )


if __name__ == "__main__":
    unittest.main()
