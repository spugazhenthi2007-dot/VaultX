"""Constants for the VaultX vault format v2.

Rule S7: never change these string values after release, because they are
bound into authenticated data and derived key material.
"""

FORMAT_VERSION = 2
KEY_LENGTH = 32
NONCE_LENGTH = 12
SALT_LENGTH = 16
VAULT_ID_LENGTH = 16
PAD_BUCKET = 256
MAX_PLAINTEXT = 1_000_000  # bytes, per blob
LABEL_META = b"VaultX/v2/meta-key"
LABEL_SECRET = b"VaultX/v2/secret-key"
LABEL_INTEGRITY = b"VaultX/v2/integrity-key"
LABEL_RECOVERY_KEK = b"VaultX/v2/recovery-kek"
AAD_SLOT = b"VaultX/v2/slot|"
AAD_RECORD = b"VaultX/v2/record|"
AAD_INTEGRITY = b"VaultX/v2/integrity|"
SQLITE_APPLICATION_ID = 0x56545800  # "VTX\0"
SQLITE_USER_VERSION = 2
