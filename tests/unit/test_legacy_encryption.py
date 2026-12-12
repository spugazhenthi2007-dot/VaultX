import unittest

from cryptography.exceptions import InvalidTag

from vaultx.crypto.legacy import encrypt_legacy_data, decrypt_legacy_data


class TestLegacyEncryption(unittest.TestCase):
    def test_legacy_round_trip_for_migration(self):
        encrypted = encrypt_legacy_data("legacy secret", "LegacyPassword123!")
        self.assertEqual(
            decrypt_legacy_data(encrypted, "LegacyPassword123!"),
            "legacy secret",
        )

    def test_wrong_password_rejected(self):
        encrypted = encrypt_legacy_data("legacy secret", "right")
        with self.assertRaises(InvalidTag):
            decrypt_legacy_data(encrypted, "wrong")

    def test_legacy_format_uses_random_salt_and_nonce(self):
        first = encrypt_legacy_data("same", "password")
        second = encrypt_legacy_data("same", "password")
        self.assertNotEqual(first["salt"], second["salt"])
        self.assertNotEqual(first["nonce"], second["nonce"])


if __name__ == "__main__":
    unittest.main()
