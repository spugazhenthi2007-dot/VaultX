
import unittest

from cryptography.exceptions import InvalidTag

from vaultx.crypto.key_manager import (
    create_protected_dek,
    unlock_dek,
)
from vaultx.crypto.encryption import encrypt_data, decrypt_data


class TestKeyManager(unittest.TestCase):

    def test_dek_can_be_unlocked(self):
        protected = create_protected_dek("correct horse battery staple")
        dek = unlock_dek("correct horse battery staple", protected)
        self.assertEqual(len(dek), 32)

    def test_wrong_password_is_rejected(self):
        protected = create_protected_dek("correct password")
        with self.assertRaises(ValueError):
            unlock_dek("wrong password", protected)

    def test_each_vault_gets_a_unique_dek(self):
        first = create_protected_dek("same password")
        second = create_protected_dek("same password")

        first_dek = unlock_dek("same password", first)
        second_dek = unlock_dek("same password", second)

        self.assertNotEqual(first_dek, second_dek)

    def test_credentials_use_dek(self):
        protected = create_protected_dek("vault password")
        dek = unlock_dek("vault password", protected)

        encrypted = encrypt_data(b"secret credential", dek)
        decrypted = decrypt_data(encrypted, dek)

        self.assertEqual(decrypted, b"secret credential")

    def test_ciphertext_tampering_is_detected(self):
        protected = create_protected_dek("vault password")
        dek = unlock_dek("vault password", protected)

        encrypted = encrypt_data(b"secret credential", dek)
        damaged = dict(encrypted)
        damaged["ciphertext"] = damaged["ciphertext"][:-1] + bytes(
            [damaged["ciphertext"][-1] ^ 1]
        )

        with self.assertRaises(InvalidTag):
            decrypt_data(damaged, dek)


if __name__ == "__main__":
    unittest.main()
