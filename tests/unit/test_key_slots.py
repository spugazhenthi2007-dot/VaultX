import unittest
from unittest.mock import patch

from vaultx.crypto import kdf
from vaultx.crypto.kdf import KdfParams
from vaultx.crypto.key_slots import (
    RECOVERY_KDF_NAME,
    SLOT_PASSWORD,
    SLOT_RECOVERY,
    create_password_slot,
    create_recovery_slot,
    needs_kdf_upgrade,
    rewrap_password_slot,
    slot_aad,
    unwrap_password_slot,
    unwrap_recovery_slot,
)
from vaultx.errors import InvalidMasterPasswordError, UnsupportedVaultVersionError

FAST = KdfParams(time_cost=1, memory_kib=64, parallelism=1)
DEK = bytes(range(32))
VAULT_ID = bytes(range(16))


class TestPasswordSlot(unittest.TestCase):
    def test_create_and_unwrap(self):
        slot = create_password_slot(DEK, VAULT_ID, "master password", FAST)
        self.assertEqual(slot.slot_type, SLOT_PASSWORD)
        self.assertEqual(slot.kdf_name, "argon2id")
        self.assertEqual(slot.time_cost, 1)
        self.assertEqual(slot.memory_kib, 64)
        self.assertEqual(slot.parallelism, 1)
        self.assertEqual(len(slot.salt), 16)
        self.assertEqual(len(slot.nonce), 12)
        self.assertEqual(len(slot.wrapped_dek), 48)
        self.assertEqual(
            unwrap_password_slot(slot, VAULT_ID, "master password"), DEK
        )

    def test_wrong_password_rejected(self):
        slot = create_password_slot(DEK, VAULT_ID, "master password", FAST)
        with self.assertRaises(InvalidMasterPasswordError):
            unwrap_password_slot(slot, VAULT_ID, "wrong password")

    def test_wrong_vault_id_rejected(self):
        slot = create_password_slot(DEK, VAULT_ID, "master password", FAST)
        with self.assertRaises(InvalidMasterPasswordError):
            unwrap_password_slot(
                slot, bytes(reversed(VAULT_ID)), "master password"
            )

    def test_rewrap_uses_fresh_salt_and_nonce(self):
        first = create_password_slot(DEK, VAULT_ID, "old", FAST)
        second = rewrap_password_slot(DEK, VAULT_ID, "new", FAST)
        self.assertNotEqual(first.salt, second.salt)
        self.assertNotEqual(first.nonce, second.nonce)
        self.assertEqual(unwrap_password_slot(second, VAULT_ID, "new"), DEK)
        with self.assertRaises(InvalidMasterPasswordError):
            unwrap_password_slot(second, VAULT_ID, "old")

    def test_invalid_material_rejected(self):
        with self.assertRaises(ValueError):
            create_password_slot(b"short", VAULT_ID, "pw", FAST)
        with self.assertRaises(ValueError):
            create_password_slot(DEK, b"short", "pw", FAST)


class TestRecoverySlot(unittest.TestCase):
    def test_create_and_unwrap(self):
        slot, raw = create_recovery_slot(DEK, VAULT_ID)
        self.assertEqual(slot.slot_type, SLOT_RECOVERY)
        self.assertEqual(slot.kdf_name, RECOVERY_KDF_NAME)
        self.assertEqual(len(raw), 32)
        self.assertEqual(unwrap_recovery_slot(slot, VAULT_ID, raw), DEK)

    def test_wrong_recovery_key_rejected(self):
        slot, _raw = create_recovery_slot(DEK, VAULT_ID)
        with self.assertRaises(InvalidMasterPasswordError):
            unwrap_recovery_slot(slot, VAULT_ID, bytes(32))

    def test_wrong_vault_id_rejected(self):
        slot, raw = create_recovery_slot(DEK, VAULT_ID)
        with self.assertRaises(InvalidMasterPasswordError):
            unwrap_recovery_slot(slot, bytes(reversed(VAULT_ID)), raw)

    def test_unsupported_recovery_kdf_rejected(self):
        slot, raw = create_recovery_slot(DEK, VAULT_ID)
        broken = type(slot)(
            slot_type=slot.slot_type,
            kdf_name="argon2id",
            time_cost=1,
            memory_kib=64,
            parallelism=1,
            salt=slot.salt,
            nonce=slot.nonce,
            wrapped_dek=slot.wrapped_dek,
        )
        with self.assertRaises(UnsupportedVaultVersionError):
            unwrap_recovery_slot(broken, VAULT_ID, raw)


class TestSlotAad(unittest.TestCase):
    def test_parameters_are_bound(self):
        base = slot_aad(VAULT_ID, SLOT_PASSWORD, "argon2id", 1, 64, 1)
        self.assertNotEqual(
            base, slot_aad(VAULT_ID, SLOT_PASSWORD, "argon2id", 2, 64, 1)
        )
        self.assertNotEqual(
            base, slot_aad(VAULT_ID, SLOT_RECOVERY, "argon2id", 1, 64, 1)
        )

    def test_invalid_values_rejected(self):
        with self.assertRaises(ValueError):
            slot_aad(VAULT_ID, "other", "argon2id", 1, 64, 1)
        with self.assertRaises(ValueError):
            slot_aad(b"short", SLOT_PASSWORD, "argon2id", 1, 64, 1)


class TestKdfUpgradeDetection(unittest.TestCase):
    def test_weaker_slot_needs_upgrade(self):
        slot = create_password_slot(DEK, VAULT_ID, "pw", FAST)
        with patch.object(kdf, "DEFAULT_PARAMS", KdfParams(3, 65536, 4)):
            self.assertTrue(needs_kdf_upgrade(slot))

    def test_stronger_slot_does_not_need_upgrade(self):
        slot = create_password_slot(DEK, VAULT_ID, "pw", KdfParams(3, 65536, 4))
        with patch.object(kdf, "DEFAULT_PARAMS", FAST):
            self.assertFalse(needs_kdf_upgrade(slot))

    def test_recovery_slot_never_needs_upgrade(self):
        slot, _raw = create_recovery_slot(DEK, VAULT_ID)
        with patch.object(kdf, "DEFAULT_PARAMS", KdfParams(3, 65536, 4)):
            self.assertFalse(needs_kdf_upgrade(slot))


if __name__ == "__main__":
    unittest.main()
