"""VaultX exception hierarchy.

Exception messages are intentionally generic: they never include secret
values, user names, or filesystem paths.
"""


class VaultXError(Exception):
    """Base class for all VaultX errors."""


class InvalidMasterPasswordError(VaultXError, ValueError):
    """The supplied master password did not unlock the vault."""


class VaultLockedError(VaultXError, PermissionError):
    """The vault session is locked."""


class VaultIntegrityError(VaultXError):
    """The vault failed an integrity or authentication check."""


class UnsupportedVaultVersionError(VaultXError):
    """The vault format or its parameters are not supported."""


class VaultNotFoundError(VaultXError):
    """No vault exists at the expected location."""


class ThrottledError(VaultXError):
    """Too many failed attempts; the caller must wait."""

    def __init__(self, retry_after: float) -> None:
        super().__init__("Too many attempts.")
        self.retry_after = retry_after


class RecoveryKeyFormatError(VaultXError, ValueError):
    """Recovery-key text is malformed or fails its checksum."""


class PolicyViolationError(VaultXError, ValueError):
    """A password does not satisfy the configured policy."""


class BackupError(VaultXError):
    """A vault backup could not be created or verified."""


class ImportFormatError(VaultXError, ValueError):
    """Imported data is malformed."""
