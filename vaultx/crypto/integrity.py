"""Whole-vault integrity tag over every stored record digest."""

from __future__ import annotations

import hashlib
import hmac

from vaultx.crypto.constants import AAD_INTEGRITY


def row_digest(
    meta_nonce: bytes,
    meta_ct: bytes,
    secret_nonce: bytes,
    secret_ct: bytes,
) -> bytes:
    """Return a stable digest of one record's four stored blobs."""
    digest = hashlib.sha256()
    for part in (meta_nonce, meta_ct, secret_nonce, secret_ct):
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


def compute_tag(
    integrity_key: bytes,
    vault_id: bytes,
    counter: int,
    rows: list[tuple[int, bytes]],
) -> bytes:
    """Compute the HMAC tag over the vault identity, counter and rows."""
    mac = hmac.new(integrity_key, digestmod=hashlib.sha256)
    mac.update(AAD_INTEGRITY)
    mac.update(vault_id)
    mac.update(counter.to_bytes(8, "big"))
    for record_id, digest in sorted(rows):
        mac.update(record_id.to_bytes(8, "big"))
        mac.update(digest)
    return mac.digest()


def verify_tag(expected: bytes, actual: bytes) -> bool:
    """Compare two tags in constant time."""
    return hmac.compare_digest(expected, actual)
