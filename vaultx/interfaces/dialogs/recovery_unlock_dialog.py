"""Recovery unlock input normalization."""

from vaultx.crypto.recovery_key import parse_recovery_key


def normalize_recovery_key(value: str) -> str:
    return "".join(value.split()).upper()


def validate_recovery_key(value: str) -> bytes:
    return parse_recovery_key(normalize_recovery_key(value))
