"""Master-password, recovery-key and KDF maintenance for vault format v2."""

from __future__ import annotations

import hmac

from vaultx.core.audit import Event, log_event
from vaultx.core.password_policy import enforce_master_password
from vaultx.core.session import VaultSession
from vaultx.core.throttle import AttemptThrottle
from vaultx.crypto import kdf
from vaultx.crypto.key_slots import (
    SLOT_PASSWORD,
    SLOT_RECOVERY,
    KeySlot,
    create_password_slot,
    create_recovery_slot,
    needs_kdf_upgrade,
    unwrap_password_slot,
)
from vaultx.crypto.recovery_key import format_recovery_key
from vaultx.errors import (
    InvalidMasterPasswordError,
    ThrottledError,
    VaultNotFoundError,
)
from vaultx.storage import database, vault_store

_AUTH_FAILURE = "Incorrect master password or damaged vault."
_THROTTLE = AttemptThrottle()


def _check_throttle() -> None:
    try:
        _THROTTLE.check()
    except ThrottledError:
        log_event(Event.THROTTLED)
        raise


def _require_new_password(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("New master password cannot be empty.")
    return value


def _find_slot(slots: list[KeySlot], slot_type: str) -> KeySlot:
    for slot in slots:
        if slot.slot_type == slot_type:
            return slot
    if slot_type == SLOT_RECOVERY:
        raise VaultNotFoundError("No recovery key is configured.")
    raise VaultNotFoundError("Vault key material is unavailable.")


def _verify_dek(session: VaultSession, candidate: bytes) -> bytes:
    if not hmac.compare_digest(candidate, session._get_key()):
        raise InvalidMasterPasswordError(_AUTH_FAILURE)
    return candidate


def _authenticate(
    connection,
    master_password: str,
    session: VaultSession,
) -> bytes:
    header = vault_store.read_header(connection)
    if header is None:
        raise VaultNotFoundError("Vault has not been initialized.")
    slot = _find_slot(vault_store.read_slots(connection), SLOT_PASSWORD)
    dek = unwrap_password_slot(slot, header["vault_id"], master_password)
    return _verify_dek(session, dek)


def change_master_password(
    current_password: str,
    new_password: str,
    session: VaultSession,
) -> None:
    """Rewrap the password slot around the unchanged DEK."""
    session._keys()
    if not isinstance(current_password, str) or not current_password.strip():
        raise ValueError("Current master password is required.")
    replacement = _require_new_password(new_password)
    enforce_master_password(replacement)
    _check_throttle()

    try:
        with database.transaction() as connection:
            dek = _authenticate(connection, current_password, session)
            header = vault_store.read_header(connection)
            if header is None:
                raise VaultNotFoundError("Vault has not been initialized.")
            vault_store.write_slot(
                connection,
                create_password_slot(dek, header["vault_id"], replacement),
            )
    except InvalidMasterPasswordError:
        _THROTTLE.record_failure()
        log_event(Event.UNLOCK_FAIL)
        raise
    _THROTTLE.record_success()
    log_event(Event.PASSWORD_CHANGED)


def create_or_replace_recovery_key(
    master_password: str,
    session: VaultSession,
) -> str:
    """Create a fresh recovery slot and return the formatted key once."""
    session._keys()
    if not isinstance(master_password, str) or not master_password.strip():
        raise ValueError("Master password is required.")
    _check_throttle()

    try:
        with database.transaction() as connection:
            dek = _authenticate(connection, master_password, session)
            header = vault_store.read_header(connection)
            if header is None:
                raise VaultNotFoundError("Vault has not been initialized.")
            slot, raw_key = create_recovery_slot(dek, header["vault_id"])
            vault_store.write_slot(connection, slot)
    except InvalidMasterPasswordError:
        _THROTTLE.record_failure()
        log_event(Event.UNLOCK_FAIL)
        raise
    _THROTTLE.record_success()
    log_event(Event.RECOVERY_KEY_CREATED)
    return format_recovery_key(raw_key)


def has_recovery_key() -> bool:
    """Return True when a recovery slot is stored."""
    database.initialize_database()
    with database.get_connection() as connection:
        if database.detect_format(connection) != "v2":
            return False
        return any(
            slot.slot_type == SLOT_RECOVERY
            for slot in vault_store.read_slots(connection)
        )


def reset_master_password_with_recovery(
    session: VaultSession,
    new_password: str,
) -> str:
    """Replace both slots while a recovery-key session is active."""
    session._keys()
    if not getattr(session, "_recovery_unlocked", False):
        raise PermissionError("A recovery-key session is required.")
    replacement = _require_new_password(new_password)
    enforce_master_password(replacement)
    dek = session._get_key()

    with database.transaction() as connection:
        header = vault_store.read_header(connection)
        if header is None:
            raise VaultNotFoundError("Vault has not been initialized.")
        vault_id = header["vault_id"]
        vault_store.write_slot(
            connection,
            create_password_slot(dek, vault_id, replacement),
        )
        slot, raw_key = create_recovery_slot(dek, vault_id)
        vault_store.write_slot(connection, slot)
        recovery_text = format_recovery_key(raw_key)
    log_event(Event.PASSWORD_CHANGED)
    return recovery_text


def upgrade_kdf_if_needed(
    master_password: str,
    session: VaultSession,
) -> bool:
    """Upgrade a weak password slot to the current Argon2id parameters."""
    session._keys()
    with database.transaction() as connection:
        header = vault_store.read_header(connection)
        if header is None:
            raise VaultNotFoundError("Vault has not been initialized.")
        vault_id = header["vault_id"]
        slot = _find_slot(vault_store.read_slots(connection), SLOT_PASSWORD)
        if not needs_kdf_upgrade(slot):
            return False
        dek = unwrap_password_slot(slot, vault_id, master_password)
        _verify_dek(session, dek)
        vault_store.write_slot(
            connection,
            create_password_slot(dek, vault_id, master_password, kdf.DEFAULT_PARAMS),
        )
        return True
