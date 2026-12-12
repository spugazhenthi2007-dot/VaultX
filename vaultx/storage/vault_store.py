"""Pure-SQL access to the v2 vault tables.

No cryptographic operations happen here; blobs are validated for shape and
type only, so malformed storage is rejected before any decryption attempt.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from typing import TypedDict

from vaultx.crypto.constants import (
    FORMAT_VERSION,
    KEY_LENGTH,
    NONCE_LENGTH,
    SALT_LENGTH,
    VAULT_ID_LENGTH,
)
from vaultx.crypto.key_slots import KeySlot
from vaultx.errors import VaultIntegrityError

_HEADER_TAG_LENGTH = 32
_WRAPPED_DEK_LENGTH = KEY_LENGTH + 16
_MIN_CIPHERTEXT = 16 + 256


class Header(TypedDict):
    """The single ``vault_meta`` row."""

    format_version: int
    vault_id: bytes
    write_counter: int
    integrity_tag: bytes
    failed_attempts: int
    locked_until: float
    created_at: str


class RecordRow(TypedDict):
    """One encrypted credential record."""

    id: int
    meta_nonce: bytes
    meta_ct: bytes
    secret_nonce: bytes
    secret_ct: bytes


class RecordBlobs(TypedDict):
    """The four blobs that make up a record."""

    meta_nonce: bytes
    meta_ct: bytes
    secret_nonce: bytes
    secret_ct: bytes


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _as_int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise VaultIntegrityError("Invalid vault record.")
    return value


def _as_float(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise VaultIntegrityError("Invalid vault record.")
    return float(value)


def _as_str(value: object) -> str:
    if not isinstance(value, str):
        raise VaultIntegrityError("Invalid vault record.")
    return value


def _as_bytes(
    value: object,
    *,
    length: int | None = None,
    minimum: int | None = None,
) -> bytes:
    if not isinstance(value, bytes):
        raise VaultIntegrityError("Invalid vault record.")
    if length is not None and len(value) != length:
        raise VaultIntegrityError("Invalid vault record.")
    if minimum is not None and len(value) < minimum:
        raise VaultIntegrityError("Invalid vault record.")
    return value


def _parse_header(row: tuple) -> Header:
    return Header(
        format_version=_as_int(row[1]),
        vault_id=_as_bytes(row[2], length=VAULT_ID_LENGTH),
        write_counter=_as_int(row[3]),
        integrity_tag=_as_bytes(row[4], length=_HEADER_TAG_LENGTH),
        failed_attempts=_as_int(row[5]),
        locked_until=_as_float(row[6]),
        created_at=_as_str(row[7]),
    )


def read_header(connection: sqlite3.Connection) -> Header | None:
    """Return the vault header, validating its shape."""
    row = connection.execute(
        """
        SELECT id, format_version, vault_id, write_counter, integrity_tag,
               failed_attempts, locked_until, created_at
        FROM vault_meta WHERE id = 1
        """
    ).fetchone()
    if row is None:
        return None
    header = _parse_header(row)
    if header["format_version"] != FORMAT_VERSION:
        raise VaultIntegrityError("Unsupported vault format.")
    return header


def init_header(
    connection: sqlite3.Connection,
    vault_id: bytes,
    tag: bytes,
    created_at: str,
) -> None:
    """Insert the singleton header row."""
    connection.execute(
        """
        INSERT INTO vault_meta
            (id, format_version, vault_id, write_counter, integrity_tag,
             failed_attempts, locked_until, created_at)
        VALUES (1, ?, ?, 0, ?, 0, 0, ?)
        """,
        (
            FORMAT_VERSION,
            _as_bytes(vault_id, length=VAULT_ID_LENGTH),
            _as_bytes(tag, length=_HEADER_TAG_LENGTH),
            created_at,
        ),
    )


def write_header(
    connection: sqlite3.Connection,
    counter: int,
    tag: bytes,
) -> None:
    """Replace the counter and integrity tag."""
    connection.execute(
        """
        UPDATE vault_meta SET write_counter = ?, integrity_tag = ? WHERE id = 1
        """,
        (counter, _as_bytes(tag, length=_HEADER_TAG_LENGTH)),
    )


def _parse_slot(row: tuple) -> KeySlot:
    return KeySlot(
        slot_type=_as_str(row[1]),
        kdf_name=_as_str(row[2]),
        time_cost=_as_int(row[3]),
        memory_kib=_as_int(row[4]),
        parallelism=_as_int(row[5]),
        salt=_as_bytes(row[6], length=SALT_LENGTH),
        nonce=_as_bytes(row[7], length=NONCE_LENGTH),
        wrapped_dek=_as_bytes(row[8], length=_WRAPPED_DEK_LENGTH),
    )


def read_slots(connection: sqlite3.Connection) -> list[KeySlot]:
    """Return every validated key slot."""
    rows = connection.execute(
        """
        SELECT slot_id, slot_type, kdf_name, kdf_time_cost, kdf_memory_kib,
               kdf_parallelism, salt, nonce, wrapped_dek
        FROM key_slots ORDER BY slot_id
        """
    ).fetchall()
    slots = [_parse_slot(row) for row in rows]
    for slot in slots:
        if slot.slot_type not in ("password", "recovery"):
            raise VaultIntegrityError("Invalid vault record.")
    return slots


def write_slot(connection: sqlite3.Connection, slot: KeySlot) -> None:
    """Insert or replace the slot for its ``slot_type``."""
    connection.execute(
        """
        INSERT OR REPLACE INTO key_slots
            (slot_type, kdf_name, kdf_time_cost, kdf_memory_kib,
             kdf_parallelism, salt, nonce, wrapped_dek, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            slot.slot_type,
            slot.kdf_name,
            slot.time_cost,
            slot.memory_kib,
            slot.parallelism,
            slot.salt,
            slot.nonce,
            slot.wrapped_dek,
            _utc_now(),
        ),
    )


def delete_slot(connection: sqlite3.Connection, slot_type: str) -> bool:
    """Delete a slot by type and report whether a row was removed."""
    cursor = connection.execute(
        "DELETE FROM key_slots WHERE slot_type = ?", (slot_type,)
    )
    return cursor.rowcount > 0


def _parse_row(row: tuple) -> RecordRow:
    return RecordRow(
        id=_as_int(row[0]),
        meta_nonce=_as_bytes(row[1], length=NONCE_LENGTH),
        meta_ct=_as_bytes(row[2], minimum=_MIN_CIPHERTEXT),
        secret_nonce=_as_bytes(row[3], length=NONCE_LENGTH),
        secret_ct=_as_bytes(row[4], minimum=_MIN_CIPHERTEXT),
    )


def list_rows(connection: sqlite3.Connection) -> list[RecordRow]:
    """Return every validated record ordered by id."""
    rows = connection.execute(
        """
        SELECT id, meta_nonce, meta_ct, secret_nonce, secret_ct
        FROM records ORDER BY id
        """
    ).fetchall()
    return [_parse_row(row) for row in rows]


def get_row(
    connection: sqlite3.Connection,
    record_id: int,
) -> RecordRow | None:
    """Return one validated record or None."""
    row = connection.execute(
        """
        SELECT id, meta_nonce, meta_ct, secret_nonce, secret_ct
        FROM records WHERE id = ?
        """,
        (record_id,),
    ).fetchone()
    return None if row is None else _parse_row(row)


def insert_row(
    connection: sqlite3.Connection,
    blobs: RecordBlobs | None = None,
    *,
    record_id: int | None = None,
) -> int:
    """Insert a record and return its id.

    With ``blobs=None`` empty placeholders are stored so an id can be
    allocated before the real ciphertext is sealed.
    """
    values = blobs or RecordBlobs(
        meta_nonce=b"\x00" * NONCE_LENGTH,
        meta_ct=b"\x00" * (16 + 256),
        secret_nonce=b"\x00" * NONCE_LENGTH,
        secret_ct=b"\x00" * (16 + 256),
    )
    params = (
        values["meta_nonce"],
        values["meta_ct"],
        values["secret_nonce"],
        values["secret_ct"],
    )
    if record_id is None:
        cursor = connection.execute(
            """
            INSERT INTO records (meta_nonce, meta_ct, secret_nonce, secret_ct)
            VALUES (?, ?, ?, ?)
            """,
            params,
        )
    else:
        cursor = connection.execute(
            """
            INSERT INTO records
                (id, meta_nonce, meta_ct, secret_nonce, secret_ct)
            VALUES (?, ?, ?, ?, ?)
            """,
            (record_id, *params),
        )
    if cursor.lastrowid is None:
        raise VaultIntegrityError("Invalid vault record.")
    return cursor.lastrowid


def update_row(
    connection: sqlite3.Connection,
    record_id: int,
    blobs: RecordBlobs,
) -> None:
    """Replace all four blobs of an existing record."""
    connection.execute(
        """
        UPDATE records
        SET meta_nonce = ?, meta_ct = ?, secret_nonce = ?, secret_ct = ?
        WHERE id = ?
        """,
        (
            blobs["meta_nonce"],
            blobs["meta_ct"],
            blobs["secret_nonce"],
            blobs["secret_ct"],
            record_id,
        ),
    )


def delete_row(connection: sqlite3.Connection, record_id: int) -> bool:
    """Delete a record and report whether a row was removed."""
    cursor = connection.execute(
        "DELETE FROM records WHERE id = ?", (record_id,)
    )
    return cursor.rowcount > 0


def get_attempt_state(connection: sqlite3.Connection) -> tuple[int, float]:
    """Return ``(failed_attempts, locked_until)`` from the header."""
    row = connection.execute(
        "SELECT failed_attempts, locked_until FROM vault_meta WHERE id = 1"
    ).fetchone()
    if row is None:
        raise VaultIntegrityError("Invalid vault record.")
    return _as_int(row[0]), _as_float(row[1])


def set_attempt_state(
    connection: sqlite3.Connection,
    failed_attempts: int,
    locked_until: float,
) -> None:
    """Persist the failed-attempt state used by throttling."""
    connection.execute(
        """
        UPDATE vault_meta
        SET failed_attempts = ?, locked_until = ?
        WHERE id = 1
        """,
        (failed_attempts, locked_until),
    )
