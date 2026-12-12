import os
import unittest

from cryptography.exceptions import InvalidTag

from vaultx.crypto.encryption import encrypt_data, decrypt_data, credential_aad


class TestEncryption(unittest.TestCase):

    def setUp(self):
        self.key = os.urandom(32)

    def test_encryption_decryption(self):
        message = b"VaultX secret data"
        encrypted = encrypt_data(message, self.key)
        self.assertEqual(decrypt_data(encrypted, self.key), message)

    def test_different_nonces(self):
        first = encrypt_data(b"Secret", self.key)
        second = encrypt_data(b"Secret", self.key)
        self.assertNotEqual(first["nonce"], second["nonce"])

    def test_wrong_key_rejected(self):
        encrypted = encrypt_data(b"Secret", self.key)
        with self.assertRaises(InvalidTag):
            decrypt_data(encrypted, os.urandom(32))

    def test_tampered_ciphertext(self):
        encrypted = encrypt_data(b"VaultX secret data", self.key)
        tampered = dict(encrypted)
        modified = bytearray(tampered["ciphertext"])
        modified[0] ^= 1
        tampered["ciphertext"] = bytes(modified)
        with self.assertRaises(InvalidTag):
            decrypt_data(tampered, self.key)

    def test_aad_mismatch_rejected(self):
        encrypted = encrypt_data(b"secret", self.key, credential_aad(1))
        with self.assertRaises(InvalidTag):
            decrypt_data(encrypted, self.key, credential_aad(2))

    def test_credential_aad_rejects_invalid_ids(self):
        for value in (0, -1, True, "1"):
            with self.subTest(value=value), self.assertRaises((TypeError, ValueError)):
                credential_aad(value)


if __name__ == "__main__":
    unittest.main()
