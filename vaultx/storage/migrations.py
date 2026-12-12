"""One-shot migration from the v1 vault format to v2."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vaultx.core.authentication import verify_master_password
from vaultx.crypto import kdf
from vaultx.crypto.constants import (
    KEY_LENGTH,
    VAULT_ID_LENGTH,
)
from vaultx.crypto.encryption import credential_aad, decrypt_data
from vaultx.crypto.integrity import compute_tag, row_digest
from vaultx.crypto.kdf import KdfParams, derive_kek
from vaultx.crypto.key_slots import create_password_slot
from vaultx.crypto.record_crypto import (
    META_PURPOSE,
    SECRET_PURPOSE,
    SubKeys,
    decode_json,
    derive_subkeys,
    encode_json,
    open_sealed,
    seal,
)
from vaultx.errors import (
    BackupError,
    InvalidMasterPasswordError,
    UnsupportedVaultVersionError,
    VaultIntegrityError,
    VaultNotFoundError,
)
from vaultx.storage import database, migrations_legacy
from vaultx.storage.vault_store import (
    RecordBlobs,
    init_header,
    insert_row,
    list_rows,
    write_header,
    write_slot,
)

V1_KDF_PARAMS = KdfParams(3, 65536, 4)
V1_DEK_AAD = b"VaultX:DEK:version:1"

_AUTH_FAILURE = "Incorrect master password or damaged vault."


class V1Plaintext(TypedDict):
    """One decrypted v1 row plus its stored creation timestamp."""

    id: int
    created_at: str
    data: dict


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _authenticate_v1(
    connection: sqlite3.Connection,
    master_password: str,
) -> bytes | None:
    """Authenticate against the v1 key material.

    Returns the v1 DEK, or ``None`` for a verifier-only legacy vault that
    has no stored data-encryption key.
    """
    if database._table_exists(connection, "vault_key"):
        row = connection.execute(
            "SELECT version, salt, nonce, wrapped_dek "
            "FROM vault_key WHERE id = 1"
        ).fetchone()
        if row is not None:
            version, salt, nonce, wrapped_dek = row
            if version != 1:
                raise UnsupportedVaultVersionError(
                    "Unsupported vault format."
                )
            try:
                kek = derive_kek(
                    master_password,
                    salt,
                    V1_KDF_PARAMS,
                    normalize=False,
                )
                dek = AESGCM(kek).decrypt(nonce, wrapped_dek, V1_DEK_AAD)
            except (InvalidTag, ValueError, TypeError):
                raise InvalidMasterPasswordError(_AUTH_FAILURE) from None
            if not isinstance(dek, bytes) or len(dek) != KEY_LENGTH:
                raise InvalidMasterPasswordError(_AUTH_FAILURE)
            return dek

    if database._table_exists(connection, "vault_auth"):
        row = connection.execute(
            "SELECT password_hash FROM vault_auth WHERE id = 1"
        ).fetchone()
        if row is not None:
            if not verify_master_password(
                master_password, {"password_hash": row[0]}
            ):
                raise InvalidMasterPasswordError(_AUTH_FAILURE)
            return None

    raise VaultNotFoundError("Vault has not been initialized.")


def _verify_backup(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        try:
            row = connection.execute("PRAGMA integrity_check").fetchone()
        except sqlite3.Error:
            raise BackupError(
                "Unable to create a verified vault backup."
            ) from None
    finally:
        connection.close()
    if row is None or row[0] != "ok":
        raise BackupError("Unable to create a verified vault backup.")


def _create_backup(database_path: Path) -> Path:
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    destination = database_path.with_name(
        f"{database_path.name}.pre-v2-{timestamp}.bak"
    )
    try:
        database.backup_database(destination)
        _verify_backup(destination)
    except (sqlite3.Error, OSError):
        raise BackupError("Unable to create a verified vault backup.") from None
    return destination


def _read_v1_plaintexts(
    connection: sqlite3.Connection,
    dek: bytes,
) -> list[V1Plaintext]:
    rows = connection.execute(
        """
        SELECT id, salt, nonce, ciphertext, created_at, aad_version
        FROM credentials ORDER BY id
        """
    ).fetchall()

    records: list[V1Plaintext] = []
    for credential_id, salt, nonce, ciphertext, created_at, aad_version in rows:
        if aad_version != 1 or salt:
            raise VaultIntegrityError(
                "Unsupported credential encryption version."
            )
        try:
            plaintext = decrypt_data(
                {"nonce": nonce, "ciphertext": ciphertext},
                dek,
                credential_aad(credential_id),
            )
        except InvalidTag:
            raise VaultIntegrityError(
                "Vault record failed authentication."
            ) from None
        try:
            decoded = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise VaultIntegrityError("Invalid record payload.") from None
        if not isinstance(decoded, dict):
            raise VaultIntegrityError("Invalid record payload.")
        records.append(
            V1Plaintext(
                id=credential_id,
                created_at=(
                    created_at
                    if isinstance(created_at, str)
                    else _utc_now()
                ),
                data=decoded,
            )
        )
    return records


def _build_meta(data: dict, created_at: str) -> dict:
    return {
        "service": data.get("service"),
        "username": data.get("username"),
        "url": data.get("url"),
        "category": data.get("category"),
        "tags": data.get("tags") or [],
        "favorite": bool(data.get("favorite", False)),
        "has_notes": bool(data.get("notes")),
        "created_at": created_at,
        "updated_at": created_at,
        "password_updated_at": created_at,
    }


def _build_secret(data: dict) -> dict:
    return {
        "password": data.get("password", ""),
        "notes": data.get("notes"),
        "totp": None,
        "password_history": [],
    }


def _rows_for_tag(connection: sqlite3.Connection) -> list[tuple[int, bytes]]:
    return [
        (
            row["id"],
            row_digest(
                row["meta_nonce"],
                row["meta_ct"],
                row["secret_nonce"],
                row["secret_ct"],
            ),
        )
        for row in list_rows(connection)
    ]


def _plaintext_digest(service: object, password: object) -> bytes:
    text = f"{service!r}\x00{password!r}".encode()
    return hashlib.sha256(text).digest()


def _verify_migrated_rows(
    old_records: list[V1Plaintext],
    connection: sqlite3.Connection,
    subkeys: SubKeys,
    vault_id: bytes,
) -> None:
    new_rows = list_rows(connection)
    if len(new_rows) != len(old_records):
        raise VaultIntegrityError("Vault migration verification failed.")

    expected = {
        record["id"]: _plaintext_digest(
            record["data"].get("service"),
            record["data"].get("password"),
        )
        for record in old_records
    }

    for row in new_rows:
        credential_id = row["id"]
        meta = decode_json(
            open_sealed(
                row["meta_nonce"],
                row["meta_ct"],
                subkeys.meta,
                META_PURPOSE,
                vault_id,
                credential_id,
            )
        )
        secret = decode_json(
            open_sealed(
                row["secret_nonce"],
                row["secret_ct"],
                subkeys.secret,
                SECRET_PURPOSE,
                vault_id,
                credential_id,
            )
        )
        actual = _plaintext_digest(
            meta.get("service"), secret.get("password")
        )
        wanted = expected.get(credential_id)
        if wanted is None or not hmac.compare_digest(wanted, actual):
            raise VaultIntegrityError(
                "Vault migration verification failed."
            )


def migrate_to_v2(master_password: str) -> None:
    """Migrate a v1 vault to v2, or return immediately if already v2."""
    database_path = Path(database.DATABASE_PATH)

    with database.get_connection() as connection:
        format_name = database.detect_format(connection)
        if format_name == "v2":
            return
        if format_name == "empty":
            raise VaultNotFoundError("Vault has not been initialized.")
        v1_dek = _authenticate_v1(connection, master_password)

    working_dek = (
        v1_dek if v1_dek is not None else os.urandom(KEY_LENGTH)
    )
    _create_backup(database_path)

    with database.transaction() as connection:
        if database.detect_format(connection) == "v2":
            return

        try:
            migrations_legacy.upgrade_rows_to_v1(
                connection, master_password, working_dek
            )
            old_records = _read_v1_plaintexts(connection, working_dek)
        except InvalidTag:
            raise VaultIntegrityError(
                "Vault record failed authentication."
            ) from None

        database.create_v2_schema(connection)

        vault_id = os.urandom(VAULT_ID_LENGTH)
        dek = os.urandom(KEY_LENGTH)
        subkeys = derive_subkeys(dek, vault_id)

        for record in old_records:
            credential_id = record["id"]
            meta_nonce, meta_ct = seal(
                encode_json(
                    _build_meta(record["data"], record["created_at"])
                ),
                subkeys.meta,
                META_PURPOSE,
                vault_id,
                credential_id,
            )
            secret_nonce, secret_ct = seal(
                encode_json(_build_secret(record["data"])),
                subkeys.secret,
                SECRET_PURPOSE,
                vault_id,
                credential_id,
            )
            insert_row(
                connection,
                RecordBlobs(
                    meta_nonce=meta_nonce,
                    meta_ct=meta_ct,
                    secret_nonce=secret_nonce,
                    secret_ct=secret_ct,
                ),
                record_id=credential_id,
            )

        write_slot(
            connection,
            create_password_slot(
                dek,
                vault_id,
                master_password,
                kdf.DEFAULT_PARAMS,
            ),
        )

        counter = 1
        tag = compute_tag(
            subkeys.integrity,
            vault_id,
            counter,
            _rows_for_tag(connection),
        )
        init_header(connection, vault_id, tag, _utc_now())
        write_header(connection, counter, tag)

        _verify_migrated_rows(
            old_records, connection, subkeys, vault_id
        )

        connection.execute("DROP TABLE IF EXISTS credentials")
        connection.execute("DROP TABLE IF EXISTS vault_key")
        connection.execute("DROP TABLE IF EXISTS vault_auth")

    try:
        vacuum_connection = database.open_connection(database_path)
        try:
            vacuum_connection.execute("VACUUM")
        finally:
            vacuum_connection.close()
    except sqlite3.Error:
        pass
