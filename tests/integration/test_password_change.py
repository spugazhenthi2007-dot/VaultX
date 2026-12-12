import unittest
from unittest.mock import patch

from tests.helpers import VaultTestCase
from vaultx.core.manager import (
    initialize_vault,
    load_credentials,
    reveal_credential_password,
    save_credential,
    unlock_vault,
    unlock_with_recovery_key,
)
from vaultx.core.password_management import (
    change_master_password,
    create_or_replace_recovery_key,
    has_recovery_key,
    reset_master_password_with_recovery,
    upgrade_kdf_if_needed,
)
from vaultx.crypto import kdf
from vaultx.crypto.kdf import KdfParams
from vaultx.crypto.key_slots import SLOT_PASSWORD, SLOT_RECOVERY
from vaultx.errors import (
    InvalidMasterPasswordError,
)
from vaultx.storage import database, vault_store


def _slot(slot_type):
    with database.get_connection() as connection:
        for slot in vault_store.read_slots(connection):
            if slot.slot_type == slot_type:
                return slot
    raise AssertionError("slot missing")


class TestMasterPasswordChange(VaultTestCase):

    def setUp(self):
        super().setUp()
        self.old_password = "OriginalPassword123!"
        self.new_password = "NewSecurePassword456!"
        self.recovery_key = initialize_vault(self.old_password)
        self.session = unlock_vault(self.old_password)

    def tearDown(self):
        if self.session._active:
            self.session.lock()
        super().tearDown()

    def test_successful_password_change(self):
        original_dek = self.session._get_key()

        credential_id = save_credential(
            "GitHub",
            "pugazh",
            "SecretPassword123!",
            self.session,
        )

        self.assertIsNone(
            change_master_password(
                self.old_password,
                self.new_password,
                self.session,
            )
        )

        new_session = unlock_vault(self.new_password)

        try:
            self.assertEqual(new_session._get_key(), original_dek)
            credentials = load_credentials(new_session)
            self.assertEqual(len(credentials), 1)
            self.assertEqual(credentials[0]["id"], credential_id)
            self.assertEqual(
                reveal_credential_password(
                    credential_id, self.new_password, new_session
                ),
                "SecretPassword123!",
            )
        finally:
            new_session.lock()

    def test_old_password_no_longer_unlocks_vault(self):
        change_master_password(
            self.old_password,
            self.new_password,
            self.session,
        )

        with self.assertRaises(InvalidMasterPasswordError):
            unlock_vault(self.old_password)

    def test_wrong_current_password_is_rejected(self):
        before = _slot(SLOT_PASSWORD)

        with self.assertRaises(InvalidMasterPasswordError):
            change_master_password(
                "IncorrectPassword123!",
                self.new_password,
                self.session,
            )

        self.assertEqual(_slot(SLOT_PASSWORD), before)

    def test_empty_new_password_is_rejected(self):
        before = _slot(SLOT_PASSWORD)

        with self.assertRaises(ValueError):
            change_master_password(self.old_password, "", self.session)

        self.assertEqual(_slot(SLOT_PASSWORD), before)

    def test_new_password_slot_uses_fresh_salt_and_nonce(self):
        before = _slot(SLOT_PASSWORD)

        change_master_password(
            self.old_password,
            self.new_password,
            self.session,
        )

        after = _slot(SLOT_PASSWORD)

        self.assertNotEqual(before.salt, after.salt)
        self.assertNotEqual(before.nonce, after.nonce)
        self.assertNotEqual(before.wrapped_dek, after.wrapped_dek)

    def test_password_change_does_not_touch_recovery_slot(self):
        before = _slot(SLOT_RECOVERY)

        change_master_password(
            self.old_password,
            self.new_password,
            self.session,
        )

        self.assertEqual(_slot(SLOT_RECOVERY), before)

    def test_recovery_key_still_unlocks_after_password_change(self):
        change_master_password(
            self.old_password,
            self.new_password,
            self.session,
        )
        recovery_session = unlock_with_recovery_key(self.recovery_key)
        try:
            self.assertTrue(recovery_session.is_active)
        finally:
            recovery_session.lock()


class TestRecoveryKeyManagement(VaultTestCase):

    def setUp(self):
        super().setUp()
        self.password = "VaultPassword123!"
        self.recovery_key = initialize_vault(self.password)
        self.session = unlock_vault(self.password)

    def tearDown(self):
        if self.session._active:
            self.session.lock()
        super().tearDown()

    def test_has_recovery_key(self):
        self.assertTrue(has_recovery_key())

    def test_create_or_replace_recovery_key(self):
        before = _slot(SLOT_RECOVERY)
        text = create_or_replace_recovery_key(self.password, self.session)
        after = _slot(SLOT_RECOVERY)
        self.assertEqual(len(text.split("-")), 11)
        self.assertNotEqual(before, after)

    def test_reset_with_recovery_rotates_both_slots(self):
        old_recovery = self.recovery_key
        recovery_session = unlock_with_recovery_key(old_recovery)
        try:
            new_recovery = reset_master_password_with_recovery(
                recovery_session, "BrandNewPassword789!"
            )
        finally:
            recovery_session.lock()

        self.assertNotEqual(new_recovery, old_recovery)

        with self.assertRaises(InvalidMasterPasswordError):
            unlock_with_recovery_key(old_recovery)

        new_session = unlock_with_recovery_key(new_recovery)
        try:
            self.assertTrue(new_session.is_active)
        finally:
            new_session.lock()

        password_session = unlock_vault("BrandNewPassword789!")
        password_session.lock()

    def test_reset_requires_recovery_session(self):
        with self.assertRaises(PermissionError):
            reset_master_password_with_recovery(
                self.session, "BrandNewPassword789!"
            )


class TestKdfUpgrade(VaultTestCase):

    def setUp(self):
        super().setUp()
        self.password = "VaultPassword123!"
        initialize_vault(self.password)
        self.session = unlock_vault(self.password)

    def tearDown(self):
        if self.session._active:
            self.session.lock()
        super().tearDown()

    def test_weaker_slot_is_upgraded(self):
        self.assertEqual(_slot(SLOT_PASSWORD).time_cost, 1)

        with patch.object(kdf, "DEFAULT_PARAMS", KdfParams(3, 65536, 4)):
            self.assertTrue(upgrade_kdf_if_needed(self.password, self.session))

        upgraded = _slot(SLOT_PASSWORD)
        self.assertEqual(upgraded.time_cost, 3)
        self.assertEqual(upgraded.memory_kib, 65536)
        self.assertEqual(upgraded.parallelism, 4)

    def test_current_slot_is_not_upgraded(self):
        self.assertFalse(upgrade_kdf_if_needed(self.password, self.session))

    def test_wrong_password_does_not_upgrade(self):
        before = _slot(SLOT_PASSWORD)
        with patch.object(
            kdf, "DEFAULT_PARAMS", KdfParams(3, 65536, 4)
        ), self.assertRaises(InvalidMasterPasswordError):
            upgrade_kdf_if_needed("WrongPassword123!", self.session)
        self.assertEqual(_slot(SLOT_PASSWORD), before)


if __name__ == "__main__":
    unittest.main()
