"""Application services for the encrypted credential vault (format v2)."""

from __future__ import annotations

import hmac
import os
from datetime import UTC, datetime
from typing import Literal

from vaultx.core.audit import Event, log_event
from vaultx.core.credential import Credential
from vaultx.core.password_policy import enforce_master_password
from vaultx.core.rollback_anchor import check_anchor, record_anchor
from vaultx.core.session import VaultSession
from vaultx.core.throttle import AttemptThrottle
from vaultx.crypto import record_crypto
from vaultx.crypto.constants import KEY_LENGTH, VAULT_ID_LENGTH
from vaultx.crypto.integrity import compute_tag, row_digest, verify_tag
from vaultx.crypto.key_slots import (
    SLOT_PASSWORD,
    SLOT_RECOVERY,
    KeySlot,
    create_password_slot,
    create_recovery_slot,
    unwrap_password_slot,
    unwrap_recovery_slot,
)
from vaultx.crypto.record_crypto import (
    META_PURPOSE,
    SECRET_PURPOSE,
    SubKeys,
    decode_json,
    derive_subkeys,
    encode_json,
    seal,
)
from vaultx.crypto.recovery_key import format_recovery_key, parse_recovery_key
from vaultx.errors import (
    InvalidMasterPasswordError,
    ThrottledError,
    UnsupportedVaultVersionError,
    VaultIntegrityError,
    VaultNotFoundError,
)
from vaultx.storage import database, vault_store
from vaultx.storage.vault_store import Header, RecordBlobs, RecordRow

__all__ = [
    "VaultSession",
    "edit_credential",
    "get_credential",
    "initialize_vault",
    "load_credentials",
    "remove_credential",
    "reveal_credential_password",
    "reveal_credential_secrets",
    "save_credential",
    "save_credentials_bulk",
    "store_credential",
    "unlock_vault",
    "unlock_with_recovery_key",
    "vault_state",
]

ALLOWED_FIELDS = {
    "service",
    "username",
    "password",
    "url",
    "category",
    "tags",
    "notes",
    "favorite",
    "totp",
}

SECRET_FIELDS = {"password", "notes", "totp"}
MAX_HISTORY = 5

_AUTH_FAILURE = "Incorrect master password or damaged vault."
_VALIDATION_PASSWORD = os.urandom(16).hex()
_THROTTLE = AttemptThrottle()


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _check_throttle() -> None:
    try:
        _THROTTLE.check()
    except ThrottledError:
        log_event(Event.THROTTLED)
        raise


def open_sealed(
    nonce: bytes,
    ciphertext: bytes,
    key: bytes,
    purpose: bytes,
    vault_id: bytes,
    record_id: int,
) -> bytes:
    """Open one sealed blob through :mod:`vaultx.crypto.record_crypto`."""
    return record_crypto.open_sealed(
        nonce, ciphertext, key, purpose, vault_id, record_id
    )


def _require_password(value: object, message: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(message)
    return value


def _require_credential_id(value: object) -> int:
    """Return a positive, non-boolean integer credential identifier."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError("Invalid credential ID.")
    return value


def _find_slot(slots: list[KeySlot], slot_type: str) -> KeySlot:
    for slot in slots:
        if slot.slot_type == slot_type:
            return slot
    raise VaultNotFoundError("Vault key material is unavailable.")


def _tag_rows(connection) -> list[tuple[int, bytes]]:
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
        for row in vault_store.list_rows(connection)
    ]


def _verify_connection(connection, keys: SubKeys, vault_id: bytes) -> Header:
    """Verify the whole-vault integrity tag for an open connection."""
    header = vault_store.read_header(connection)
    if header is None:
        raise VaultNotFoundError("Vault has not been initialized.")
    if header["vault_id"] != vault_id:
        log_event(Event.INTEGRITY_FAIL)
        raise VaultIntegrityError("Vault data failed its integrity check.")
    expected = compute_tag(
        keys.integrity,
        vault_id,
        header["write_counter"],
        _tag_rows(connection),
    )
    if not verify_tag(expected, header["integrity_tag"]):
        log_event(Event.INTEGRITY_FAIL)
        raise VaultIntegrityError("Vault data failed its integrity check.")
    return header


def _open_meta(
    row: RecordRow,
    keys: SubKeys,
    vault_id: bytes,
) -> dict:
    try:
        return decode_json(
            open_sealed(
                row["meta_nonce"],
                row["meta_ct"],
                keys.meta,
                META_PURPOSE,
                vault_id,
                row["id"],
            )
        )
    except VaultIntegrityError:
        raise
    except Exception:
        log_event(Event.INTEGRITY_FAIL)
        raise VaultIntegrityError("Vault record failed authentication.") from None


def _open_secret(
    row: RecordRow,
    keys: SubKeys,
    vault_id: bytes,
) -> dict:
    try:
        return decode_json(
            open_sealed(
                row["secret_nonce"],
                row["secret_ct"],
                keys.secret,
                SECRET_PURPOSE,
                vault_id,
                row["id"],
            )
        )
    except VaultIntegrityError:
        raise
    except Exception:
        log_event(Event.INTEGRITY_FAIL)
        raise VaultIntegrityError("Vault record failed authentication.") from None


def _seal_record(
    credential: Credential,
    keys: SubKeys,
    vault_id: bytes,
    record_id: int,
    *,
    now: str,
    created_at: str | None = None,
    password_updated_at: str | None = None,
    password_history: list[dict] | None = None,
    totp: str | None = None,
) -> RecordBlobs:
    meta = credential.to_meta_dict()
    meta["created_at"] = created_at or now
    meta["updated_at"] = now
    meta["password_updated_at"] = password_updated_at or now

    secret = credential.to_secret_dict()
    secret["totp"] = totp
    secret["password_history"] = password_history or []

    meta_nonce, meta_ct = seal(
        encode_json(meta),
        keys.meta,
        META_PURPOSE,
        vault_id,
        record_id,
    )
    secret_nonce, secret_ct = seal(
        encode_json(secret),
        keys.secret,
        SECRET_PURPOSE,
        vault_id,
        record_id,
    )
    return RecordBlobs(
        meta_nonce=meta_nonce,
        meta_ct=meta_ct,
        secret_nonce=secret_nonce,
        secret_ct=secret_ct,
    )


def _mutate(session: VaultSession, operation):
    """Run ``operation(connection, header)`` under a verified transaction."""
    keys = session._keys()
    vault_id = session.vault_id
    with database.transaction() as connection:
        header = _verify_connection(connection, keys, vault_id)
        result = operation(connection, header)
        counter = header["write_counter"] + 1
        tag = compute_tag(
            keys.integrity,
            vault_id,
            counter,
            _tag_rows(connection),
        )
        vault_store.write_header(connection, counter, tag)
        return result


def vault_state() -> Literal["none", "needs_migration", "ready"]:
    """Return the on-disk vault state without authenticating."""
    database.initialize_database()
    with database.get_connection() as connection:
        format_name = database.detect_format(connection)
    if format_name == "empty":
        return "none"
    if format_name == "v1":
        return "needs_migration"
    return "ready"


def record_session_anchor(session: VaultSession) -> None:
    """Record the current write counter when an unlocked session is locked."""
    if not session.is_active:
        return
    try:
        with database.get_connection() as connection:
            header = vault_store.read_header(connection)
    except Exception:  # rollback anchoring must never prevent locking
        return
    if header is not None and header["vault_id"] == session.vault_id:
        record_anchor(session.vault_id, header["write_counter"])


def initialize_vault(
    master_password: str,
    *,
    create_recovery_key: bool = True,
) -> str | None:
    """Create a new vault and return the one-time recovery key text, if any."""
    password = _require_password(
        master_password, "Master password cannot be empty."
    )
    enforce_master_password(password)
    database.initialize_database()

    with database.transaction() as connection:
        if database.detect_format(connection) != "empty":
            raise RuntimeError("Vault is already initialized.")

        database.create_v2_schema(connection)

        vault_id = os.urandom(VAULT_ID_LENGTH)
        dek = os.urandom(KEY_LENGTH)
        subkeys = derive_subkeys(dek, vault_id)

        vault_store.write_slot(
            connection,
            create_password_slot(dek, vault_id, password),
        )

        recovery_text: str | None = None
        if create_recovery_key:
            recovery_slot, recovery_raw = create_recovery_slot(dek, vault_id)
            vault_store.write_slot(connection, recovery_slot)
            recovery_text = format_recovery_key(recovery_raw)

        tag = compute_tag(
            subkeys.integrity,
            vault_id,
            0,
            [],
        )
        vault_store.init_header(connection, vault_id, tag, _utc_now())
        return recovery_text


def _migrate_if_needed(master_password: str) -> None:
    with database.get_connection() as connection:
        format_name = database.detect_format(connection)
    if format_name == "empty":
        raise VaultNotFoundError("Vault has not been initialized.")
    if format_name == "v1":
        from vaultx.storage.migrations import migrate_to_v2

        migrate_to_v2(master_password)


def _load_slots(connection) -> list[KeySlot]:
    return vault_store.read_slots(connection)


def unlock_vault(master_password: str) -> VaultSession:
    """Authenticate with the master password and return an unlocked session."""
    password = _require_password(
        master_password, "Master password cannot be empty."
    )
    database.initialize_database()
    _check_throttle()
    dek = b""
    vault_id = b""
    try:
        _migrate_if_needed(password)

        with database.get_connection() as connection:
            header = vault_store.read_header(connection)
            if header is None:
                raise VaultNotFoundError("Vault has not been initialized.")
            vault_id = header["vault_id"]
            password_slot = _find_slot(_load_slots(connection), SLOT_PASSWORD)
            dek = unwrap_password_slot(password_slot, vault_id, password)

        subkeys = derive_subkeys(dek, vault_id)
        with database.get_connection() as connection:
            _verify_connection(connection, subkeys, vault_id)
    except InvalidMasterPasswordError:
        _THROTTLE.record_failure()
        log_event(Event.UNLOCK_FAIL)
        raise

    _THROTTLE.record_success()
    log_event(Event.UNLOCK_OK)
    session = VaultSession(dek, vault_id)
    session._rollback_warning = check_anchor(vault_id, header["write_counter"])
    record_anchor(vault_id, header["write_counter"])
    from vaultx.core.password_management import upgrade_kdf_if_needed

    upgrade_kdf_if_needed(password, session)
    return session


def unlock_with_recovery_key(recovery_key: str) -> VaultSession:
    """Authenticate with a recovery key and return an unlocked session."""
    raw_key = parse_recovery_key(recovery_key)
    database.initialize_database()
    _check_throttle()
    dek = b""
    vault_id = b""
    try:
        with database.get_connection() as connection:
            format_name = database.detect_format(connection)
            if format_name != "v2":
                raise UnsupportedVaultVersionError(
                    "Unlock with the master password to migrate this vault."
                )
            header = vault_store.read_header(connection)
            if header is None:
                raise VaultNotFoundError("Vault has not been initialized.")
            vault_id = header["vault_id"]
            recovery_slot = _find_slot(_load_slots(connection), SLOT_RECOVERY)
            dek = unwrap_recovery_slot(recovery_slot, vault_id, raw_key)

        subkeys = derive_subkeys(dek, vault_id)
        with database.get_connection() as connection:
            _verify_connection(connection, subkeys, vault_id)
    except InvalidMasterPasswordError:
        _THROTTLE.record_failure()
        log_event(Event.UNLOCK_FAIL)
        raise

    _THROTTLE.record_success()
    log_event(Event.RECOVERY_UNLOCK)
    session = VaultSession(dek, vault_id)
    session._rollback_warning = check_anchor(vault_id, header["write_counter"])
    record_anchor(vault_id, header["write_counter"])
    session._recovery_unlocked = True
    return session


def _coerce_credential(value: Credential | dict) -> Credential:
    if isinstance(value, Credential):
        value.validate()
        return value
    if isinstance(value, dict):
        return Credential.from_dict(value)
    raise TypeError("Expected a Credential or dictionary.")


def _seal_new(connection, keys, vault_id, credential) -> int:
    record_id = vault_store.insert_row(connection)
    now = _utc_now()
    blobs = _seal_record(
        credential,
        keys,
        vault_id,
        record_id,
        now=now,
    )
    vault_store.update_row(connection, record_id, blobs)
    return record_id


def store_credential(credential: Credential, session: VaultSession) -> int:
    """Insert one credential and return its new identifier."""
    session._keys()
    candidate = _coerce_credential(credential)

    def operation(connection, header):
        return _seal_new(connection, session._keys(), session.vault_id, candidate)

    record_id = int(_mutate(session, operation))
    log_event(Event.ADD, credential_id=record_id)
    return record_id


def save_credentials_bulk(
    credentials: list[Credential],
    session: VaultSession,
) -> list[int]:
    """Insert many credentials atomically and return their identifiers."""
    session._keys()
    if isinstance(credentials, (str, bytes)) or not isinstance(credentials, list):
        raise TypeError("Credentials must be a list.")
    candidates = [_coerce_credential(item) for item in credentials]

    def operation(connection, header):
        keys = session._keys()
        return [
            _seal_new(connection, keys, session.vault_id, candidate)
            for candidate in candidates
        ]

    record_ids = list(_mutate(session, operation))
    for record_id in record_ids:
        log_event(Event.ADD, credential_id=record_id)
    return record_ids


def _coerce_credential_args(
    service,
    username,
    password,
    session,
    *,
    url,
    category,
    tags,
    notes,
    favorite,
) -> tuple[Credential, VaultSession]:
    if isinstance(service, (Credential, dict)):
        if session is None and isinstance(username, VaultSession):
            session = username
        candidate = _coerce_credential(service)
    else:
        candidate = Credential(
            service=service,
            username=username,
            password=password,
            url=url,
            category=category,
            tags=[] if tags is None else tags,
            notes=notes,
            favorite=favorite,
        )
    if session is None:
        raise TypeError("An unlocked vault session is required.")
    return candidate, session


def save_credential(
    service,
    username=None,
    password=None,
    session=None,
    *,
    url=None,
    category=None,
    tags=None,
    notes=None,
    favorite=False,
):
    """Deprecated compatibility wrapper around :func:`store_credential`."""
    candidate, active_session = _coerce_credential_args(
        service,
        username,
        password,
        session,
        url=url,
        category=category,
        tags=tags,
        notes=notes,
        favorite=favorite,
    )
    return store_credential(candidate, active_session)


def _mask(record: RecordRow, meta: dict) -> dict:
    data = dict(meta)
    data.pop("password", None)
    data.pop("notes", None)
    masked = {
        "id": record["id"],
        "data": data,
        "created_at": meta.get("created_at"),
    }
    masked["has_password"] = True
    return masked


def load_credentials(session: VaultSession) -> list[dict]:
    """Return credential metadata only; secret blobs are never opened."""
    keys = session._keys()
    vault_id = session.vault_id
    with database.get_connection() as connection:
        rows = vault_store.list_rows(connection)
        _verify_connection(connection, keys, vault_id)
        return [
            _mask(row, _open_meta(row, keys, vault_id)) for row in rows
        ]


def get_credential(credential_id, session) -> dict | None:
    """Return one credential's metadata, or None when it does not exist."""
    record_id = _require_credential_id(credential_id)
    keys = session._keys()
    vault_id = session.vault_id
    with database.get_connection() as connection:
        row = vault_store.get_row(connection, record_id)
        if row is None:
            return None
        _verify_connection(connection, keys, vault_id)
        return _mask(row, _open_meta(row, keys, vault_id))


def _reauthenticate(master_password: str, session: VaultSession) -> bytes:
    password = _require_password(
        master_password, "Master password is required to reveal credentials."
    )
    with database.get_connection() as connection:
        header = vault_store.read_header(connection)
        if header is None:
            raise VaultNotFoundError("Vault has not been initialized.")
        vault_id = header["vault_id"]
        password_slot = _find_slot(_load_slots(connection), SLOT_PASSWORD)
        dek = unwrap_password_slot(password_slot, vault_id, password)
    if not hmac.compare_digest(dek, session._get_key()):
        raise InvalidMasterPasswordError(_AUTH_FAILURE)
    return dek


def _require_secret_row(credential_id, session) -> tuple[RecordRow, SubKeys]:
    record_id = _require_credential_id(credential_id)
    keys = session._keys()
    vault_id = session.vault_id
    with database.get_connection() as connection:
        row = vault_store.get_row(connection, record_id)
        if row is None:
            raise KeyError("Credential not found.")
        _verify_connection(connection, keys, vault_id)
        return row, keys


def reveal_credential_secrets(
    credential_id,
    master_password: str,
    session: VaultSession,
) -> dict:
    """Re-authenticate and return every secret field of one credential."""
    session._keys()
    _check_throttle()
    try:
        _reauthenticate(master_password, session)
    except InvalidMasterPasswordError:
        _THROTTLE.record_failure()
        log_event(Event.UNLOCK_FAIL)
        raise
    _THROTTLE.record_success()
    row, keys = _require_secret_row(credential_id, session)
    secret = _open_secret(row, keys, session.vault_id)
    log_event(Event.REVEAL, credential_id=row["id"])
    return {
        "password": secret.get("password", ""),
        "notes": secret.get("notes"),
        "totp": secret.get("totp"),
        "password_history": secret.get("password_history") or [],
    }


def reveal_credential_password(
    credential_id: int,
    master_password: str,
    session: VaultSession,
) -> str:
    """Re-authenticate with the master password before revealing one secret."""
    secret = reveal_credential_secrets(credential_id, master_password, session)
    password = secret["password"]
    if not isinstance(password, str):
        raise VaultIntegrityError("Credential payload is invalid.")
    return password


def _merged_meta(existing: dict, updates: dict) -> dict:
    merged = {
        "service": updates.get("service", existing.get("service")),
        "username": updates.get("username", existing.get("username")),
        "url": updates.get("url", existing.get("url")),
        "category": updates.get("category", existing.get("category")),
        "tags": updates.get("tags", existing.get("tags") or []),
        "favorite": updates.get("favorite", existing.get("favorite", False)),
    }
    candidate = Credential(
        service=merged["service"],
        username=merged["username"],
        password=_VALIDATION_PASSWORD,
        url=merged["url"],
        category=merged["category"],
        tags=merged["tags"],
        favorite=merged["favorite"],
    )
    meta = candidate.to_meta_dict()
    meta["has_notes"] = bool(existing.get("has_notes"))
    meta["created_at"] = existing.get("created_at")
    meta["updated_at"] = _utc_now()
    meta["password_updated_at"] = existing.get("password_updated_at")
    return meta


def _updated_secret(existing: dict, updates: dict) -> dict:
    old_password = existing.get("password", "")
    new_password = updates.get("password", old_password)

    if "totp" in updates:
        totp = updates["totp"]
        if totp is not None and not isinstance(totp, str):
            raise TypeError("totp must be a string or None.")
    else:
        totp = existing.get("totp")

    history = [
        entry
        for entry in existing.get("password_history") or []
        if isinstance(entry, dict)
    ]
    if "password" in updates and new_password != old_password:
        history.append({"password": old_password, "changed_at": _utc_now()})
        history = history[-MAX_HISTORY:]

    notes = updates.get("notes", existing.get("notes"))
    candidate = Credential(
        service="placeholder",
        password=new_password,
        notes=notes,
    )
    if not isinstance(new_password, str):
        raise TypeError("Password must be a string.")
    candidate.password = new_password
    candidate.notes = notes
    candidate.validate()

    return {
        "password": candidate.password,
        "notes": candidate.notes,
        "totp": totp,
        "password_history": history,
    }


def edit_credential(credential_id, updates, session: VaultSession) -> None:
    """Apply a partial update, re-sealing only the tiers that changed."""
    record_id = _require_credential_id(credential_id)
    session._keys()
    if isinstance(updates, Credential):
        updates = updates.to_dict()
    if not isinstance(updates, dict):
        raise TypeError("Updates must be a Credential or dictionary.")
    unknown = set(updates) - ALLOWED_FIELDS
    if unknown:
        raise ValueError("Credential contains unsupported fields.")
    secret_touched = bool(set(updates) & SECRET_FIELDS)
    now = _utc_now()

    def operation(connection, header):
        row = vault_store.get_row(connection, record_id)
        if row is None:
            raise KeyError("Credential not found.")
        keys = session._keys()
        vault_id = session.vault_id
        meta = _open_meta(row, keys, vault_id)

        if secret_touched:
            secret = _open_secret(row, keys, vault_id)
            new_meta = _merged_meta(meta, updates)
            password_changed = (
                "password" in updates
                and updates["password"] != secret.get("password")
            )
            new_meta["updated_at"] = now
            if password_changed:
                new_meta["password_updated_at"] = now
            new_secret = _updated_secret(secret, updates)
            if password_changed:
                new_secret["password_history"][-1]["changed_at"] = now
            new_meta["has_notes"] = bool(new_secret.get("notes"))

            credential = Credential.from_parts(new_meta, new_secret)
            blobs = _seal_record(
                credential,
                keys,
                vault_id,
                record_id,
                now=now,
                created_at=new_meta.get("created_at"),
                password_updated_at=new_meta.get("password_updated_at"),
                password_history=new_secret["password_history"],
                totp=new_secret["totp"],
            )
        else:
            new_meta = _merged_meta(meta, updates)
            new_meta["updated_at"] = now
            meta_nonce, meta_ct = seal(
                encode_json(new_meta),
                keys.meta,
                META_PURPOSE,
                vault_id,
                record_id,
            )
            blobs = RecordBlobs(
                meta_nonce=meta_nonce,
                meta_ct=meta_ct,
                secret_nonce=row["secret_nonce"],
                secret_ct=row["secret_ct"],
            )

        vault_store.update_row(connection, record_id, blobs)

    _mutate(session, operation)
    log_event(Event.EDIT, credential_id=record_id)


def remove_credential(credential_id, session: VaultSession) -> None:
    """Delete one credential."""
    record_id = _require_credential_id(credential_id)
    session._keys()

    def operation(connection, header):
        if not vault_store.delete_row(connection, record_id):
            raise KeyError("Credential not found.")

    _mutate(session, operation)
    log_event(Event.DELETE, credential_id=record_id)
