"""Human-friendly encoding for the 32-byte recovery key."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

from vaultx.errors import RecoveryKeyFormatError

RECOVERY_KEY_LENGTH = 32
CHECK_LABEL = b"VaultX/v2/recovery-check"
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_GROUP = 5


def _checksum(raw: bytes) -> bytes:
    return hashlib.sha256(CHECK_LABEL + raw).digest()[:2]


def format_recovery_key(raw: bytes) -> str:
    """Encode a raw recovery key as 11 dash-separated groups of 5 chars."""
    if not isinstance(raw, bytes) or len(raw) != RECOVERY_KEY_LENGTH:
        raise RecoveryKeyFormatError("Invalid recovery key.")
    text = base64.b32encode(raw + _checksum(raw)).decode("ascii").rstrip("=")
    return "-".join(
        text[index : index + _GROUP]
        for index in range(0, len(text), _GROUP)
    )


def parse_recovery_key(text: str) -> bytes:
    """Decode recovery-key text, validating the embedded checksum."""
    if not isinstance(text, str):
        raise RecoveryKeyFormatError("Invalid recovery key.")
    cleaned = text.replace(" ", "").replace("-", "").upper()
    if not cleaned or any(char not in _ALPHABET for char in cleaned):
        raise RecoveryKeyFormatError("Invalid recovery key.")
    padding = "=" * (-len(cleaned) % 8)
    try:
        decoded = base64.b32decode(cleaned + padding)
    except (binascii.Error, ValueError):
        raise RecoveryKeyFormatError("Invalid recovery key.") from None
    if len(decoded) != RECOVERY_KEY_LENGTH + 2:
        raise RecoveryKeyFormatError("Invalid recovery key.")
    raw, check = decoded[:RECOVERY_KEY_LENGTH], decoded[RECOVERY_KEY_LENGTH:]
    if not hmac.compare_digest(check, _checksum(raw)):
        raise RecoveryKeyFormatError("Invalid recovery key.")
    canonical = base64.b32encode(raw + check).decode("ascii").rstrip("=")
    if canonical != cleaned:
        raise RecoveryKeyFormatError("Invalid recovery key.")
    return raw
