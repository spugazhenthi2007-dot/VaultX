"""Recovery-key confirmation helpers and dialog primitives."""

from __future__ import annotations


def matches_suffix(key: str, typed: str, length: int = 10) -> bool:
    """Compare a normalized recovery-key suffix without case sensitivity."""
    if not isinstance(key, str) or not isinstance(typed, str):
        return False
    normalized_key = "".join(key.split()).casefold()
    normalized_typed = "".join(typed.split()).casefold()
    return (
        len(normalized_typed) == length
        and normalized_key.endswith(normalized_typed)
    )
