
import unittest

from vaultx.core.authentication import (
    create_master_verifier,
    verify_master_password
)


class TestAuthentication(unittest.TestCase):

    def test_correct_master_password(self):
        verifier = create_master_verifier("VaultXMaster123!")
        self.assertTrue(
            verify_master_password("VaultXMaster123!", verifier)
        )

    def test_wrong_master_password(self):
        verifier = create_master_verifier("VaultXMaster123!")
        self.assertFalse(
            verify_master_password("WrongPassword123!", verifier)
        )

    def test_empty_master_password(self):
        with self.assertRaises(ValueError):
            create_master_verifier("")


if __name__ == "__main__":
    unittest.main()
