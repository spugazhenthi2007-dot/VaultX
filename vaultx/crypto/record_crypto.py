"""Per-record encryption: HKDF sub-keys, length padding, and AES-GCM seal/open."""

from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vaultx.crypto.constants import (
    AAD_RECORD,
    KEY_LENGTH,
    LABEL_INTEGRITY,
    LABEL_META,
    LABEL_SECRET,
    MAX_PLAINTEXT,
    NONCE_LENGTH,
    PAD_BUCKET,
    VAULT_ID_LENGTH,
)
from vaultx.errors import VaultIntegrityError

META_PURPOSE = b"meta"
SECRET_PURPOSE = b"secret"
_PURPOSES = (META_PURPOSE, SECRET_PURPOSE)


@dataclass(frozen=True)
class SubKeys:
    """The three purpose-separated keys derived from one vault DEK."""

    meta: bytes
    secret: bytes
    integrity: bytes


def _hkdf(dek: bytes, vault_id: bytes, label: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=vault_id,
        info=label,
    ).derive(dek)


def derive_subkeys(dek: bytes, vault_id: bytes) -> SubKeys:
    """Derive the meta, secret and integrity sub-keys for a vault."""
    if not isinstance(dek, bytes) or len(dek) != KEY_LENGTH:
        raise ValueError("Invalid data-encryption key.")
    if not isinstance(vault_id, bytes) or len(vault_id) != VAULT_ID_LENGTH:
        raise ValueError("Invalid vault identifier.")
    return SubKeys(
        meta=_hkdf(dek, vault_id, LABEL_META),
        secret=_hkdf(dek, vault_id, LABEL_SECRET),
        integrity=_hkdf(dek, vault_id, LABEL_INTEGRITY),
    )


def pad(data: bytes) -> bytes:
    """Prefix the length and zero-pad to a multiple of ``PAD_BUCKET``."""
    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes.")
    if len(data) > MAX_PLAINTEXT:
        raise ValueError("Data too large.")
    body = struct.pack(">I", len(data)) + data
    total = -(-len(body) // PAD_BUCKET) * PAD_BUCKET
    return body + b"\x00" * (total - len(body))


def unpad(padded: bytes) -> bytes:
    """Remove and validate the length prefix and zero padding."""
    if not isinstance(padded, bytes):
        raise TypeError("Padded data must be bytes.")
    if len(padded) < 4 or len(padded) % PAD_BUCKET != 0:
        raise ValueError("Invalid padding.")
    (length,) = struct.unpack(">I", padded[:4])
    if length > len(padded) - 4:
        raise ValueError("Invalid padding.")
    if any(padded[4 + length :]):
        raise ValueError("Invalid padding.")
    return padded[4 : 4 + length]


def record_aad(
    purpose: bytes,
    vault_id: bytes,
    record_id: int,
) -> bytes:
    """Bind a record ciphertext to its purpose, vault and row identity."""
    if purpose not in _PURPOSES:
        raise ValueError("Invalid record purpose.")
    if not isinstance(vault_id, bytes) or len(vault_id) != VAULT_ID_LENGTH:
        raise ValueError("Invalid vault identifier.")
    if isinstance(record_id, bool) or not isinstance(record_id, int):
        raise TypeError("Record ID must be an integer.")
    if record_id < 1:
        raise ValueError("Record ID must be positive.")
    return (
        AAD_RECORD
        + purpose
        + b"|"
        + vault_id
        + b"|"
        + record_id.to_bytes(8, "big")
    )


def seal(
    plaintext: bytes,
    key: bytes,
    purpose: bytes,
    vault_id: bytes,
    record_id: int,
) -> tuple[bytes, bytes]:
    """Encrypt one padded blob and return ``(nonce, ciphertext)``."""
    nonce = os.urandom(NONCE_LENGTH)
    ciphertext = AESGCM(key).encrypt(
        nonce,
        pad(plaintext),
        record_aad(purpose, vault_id, record_id),
    )
    return nonce, ciphertext


def open_sealed(
    nonce: bytes,
    ciphertext: bytes,
    key: bytes,
    purpose: bytes,
    vault_id: bytes,
    record_id: int,
) -> bytes:
    """Authenticate, decrypt and unpad one blob.

    ``cryptography.exceptions.InvalidTag`` is allowed to propagate; callers
    map it to :class:`vaultx.errors.VaultIntegrityError`.
    """
    if not isinstance(nonce, bytes) or len(nonce) != NONCE_LENGTH:
        raise VaultIntegrityError("Vault record failed authentication.")
    if (
        not isinstance(ciphertext, bytes)
        or len(ciphertext) < 16 + PAD_BUCKET
    ):
        raise VaultIntegrityError("Vault record failed authentication.")
    plaintext = AESGCM(key).decrypt(
        nonce,
        ciphertext,
        record_aad(purpose, vault_id, record_id),
    )
    return unpad(plaintext)


def encode_json(obj: object) -> bytes:
    """Serialize a JSON-compatible object compactly as UTF-8 bytes."""
    return json.dumps(
        obj,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def decode_json(data: bytes) -> dict:
    """Decode a UTF-8 JSON object, rejecting anything that is not a dict."""
    try:
        decoded = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise VaultIntegrityError("Invalid record payload.") from None
    if not isinstance(decoded, dict):
        raise VaultIntegrityError("Invalid record payload.")
    return decoded
