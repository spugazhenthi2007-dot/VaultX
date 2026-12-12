import unittest

from vaultx.errors import (
    BackupError,
    ImportFormatError,
    InvalidMasterPasswordError,
    PolicyViolationError,
    RecoveryKeyFormatError,
    ThrottledError,
    UnsupportedVaultVersionError,
    VaultIntegrityError,
    VaultLockedError,
    VaultNotFoundError,
    VaultXError,
)


class TestExceptionHierarchy(unittest.TestCase):
    def test_all_errors_derive_from_base(self):
        for error in (
            InvalidMasterPasswordError,
            VaultLockedError,
            VaultIntegrityError,
            UnsupportedVaultVersionError,
            VaultNotFoundError,
            ThrottledError,
            RecoveryKeyFormatError,
            PolicyViolationError,
            BackupError,
            ImportFormatError,
        ):
            self.assertTrue(issubclass(error, VaultXError))

    def test_compatibility_builtin_bases(self):
        self.assertTrue(issubclass(InvalidMasterPasswordError, ValueError))
        self.assertTrue(issubclass(VaultLockedError, PermissionError))
        self.assertTrue(issubclass(RecoveryKeyFormatError, ValueError))
        self.assertTrue(issubclass(PolicyViolationError, ValueError))
        self.assertTrue(issubclass(ImportFormatError, ValueError))

    def test_throttled_error_exposes_retry_after(self):
        error = ThrottledError(12.5)
        self.assertEqual(error.retry_after, 12.5)


if __name__ == "__main__":
    unittest.main()
