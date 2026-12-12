"""Consistent encrypted vault backups and safe restore."""

from __future__ import annotations

import os
import shutil
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path

from vaultx.core.audit import Event, log_event
from vaultx.core.settings import Settings, save_settings
from vaultx.crypto.integrity import compute_tag, row_digest, verify_tag
from vaultx.crypto.key_slots import (
    SLOT_PASSWORD,
    SLOT_RECOVERY,
    unwrap_password_slot,
    unwrap_recovery_slot,
)
from vaultx.crypto.record_crypto import derive_subkeys
from vaultx.crypto.recovery_key import parse_recovery_key
from vaultx.errors import (
    BackupError,
    InvalidMasterPasswordError,
    UnsupportedVaultVersionError,
    VaultIntegrityError,
)
from vaultx.storage import database, vault_store

BACKUP_SUFFIX = ".vaultx-backup"


def _data_dir() -> Path:
    return Path(database.DATABASE_PATH).parent


def _backup_name() -> str:
    return f"vaultx-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}{BACKUP_SUFFIX}"


def create_backup(
    dest: Path | None = None,
    *,
    settings: Settings | None = None,
) -> Path:
    """Create and verify a consistent SQLite backup."""
    destination = (
        Path(dest)
        if dest is not None
        else _data_dir() / "backups" / _backup_name()
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = database.backup_database(destination)
        database.check_database_file(result)
        if os.name != "nt":
            result.chmod(0o600)
    except (OSError, ValueError, BackupError, UnsupportedVaultVersionError) as exc:
        raise BackupError("Unable to create a verified vault backup.") from exc
    log_event(Event.BACKUP)
    return result


def prune_backups(keep: int) -> int:
    """Delete only VaultX backup files older than the newest ``keep``."""
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 0:
        raise ValueError("Backup count must be non-negative.")
    directory = _data_dir() / "backups"
    files = sorted(
        (
            path
            for path in directory.glob(f"vaultx-*{BACKUP_SUFFIX}")
            if path.is_file()
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    removed = 0
    for path in files[keep:]:
        try:
            path.unlink()
        except OSError:
            continue
        removed += 1
    return removed


def maybe_auto_backup(settings: Settings, current_counter: int) -> Path | None:
    """Back up only after the vault write counter advances."""
    if not settings.auto_backup_on_lock or current_counter <= settings.last_backup_counter:
        return None
    backup = create_backup(settings=settings)
    save_settings(
        Settings(
            auto_lock_minutes=settings.auto_lock_minutes,
            lock_on_minimize=settings.lock_on_minimize,
            clipboard_clear_seconds=settings.clipboard_clear_seconds,
            default_password_length=settings.default_password_length,
            enable_breach_check=settings.enable_breach_check,
            backup_keep_count=settings.backup_keep_count,
            auto_backup_on_lock=settings.auto_backup_on_lock,
            block_screen_capture=settings.block_screen_capture,
            last_backup_counter=current_counter,
        )
    )
    prune_backups(settings.backup_keep_count)
    return backup


def _verify_credentials(connection, password: str | None, recovery_key: str | None) -> None:
    header = vault_store.read_header(connection)
    if header is None:
        raise BackupError("Backup is not a VaultX database.")
    slots = vault_store.read_slots(connection)
    if password is not None:
        slot = next((item for item in slots if item.slot_type == SLOT_PASSWORD), None)
        if slot is None:
            raise BackupError("Backup has no password slot.")
        dek = unwrap_password_slot(slot, header["vault_id"], password)
    elif recovery_key is not None:
        slot = next((item for item in slots if item.slot_type == SLOT_RECOVERY), None)
        if slot is None:
            raise BackupError("Backup has no recovery slot.")
        dek = unwrap_recovery_slot(
            slot, header["vault_id"], parse_recovery_key(recovery_key)
        )
    else:
        raise BackupError("A password or recovery key is required.")
    keys = derive_subkeys(dek, header["vault_id"])
    rows = [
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
    expected = compute_tag(
        keys.integrity,
        header["vault_id"],
        header["write_counter"],
        rows,
    )
    if not verify_tag(expected, header["integrity_tag"]):
        raise VaultIntegrityError("Vault data failed its integrity check.")


def restore_backup(
    src: Path,
    *,
    master_password: str | None = None,
    recovery_key: str | None = None,
) -> None:
    """Verify and atomically replace the live database with a backup."""
    source = Path(src)
    try:
        database.check_database_file(source)
        connection = database.open_connection(source)
        try:
            _verify_credentials(connection, master_password, recovery_key)
        finally:
            connection.close()
    except (
        InvalidMasterPasswordError,
        VaultIntegrityError,
        UnsupportedVaultVersionError,
        ValueError,
        OSError,
    ) as exc:
        raise BackupError("Backup authentication or integrity verification failed.") from exc

    live = Path(database.DATABASE_PATH)
    safety = live.with_name(
        f"{live.name}.before-restore-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')}.bak"
    )
    temporary = live.with_name(f"{live.name}.restore.tmp")
    try:
        database.backup_database(safety)
        with open(source, "rb") as source_handle, open(temporary, "wb") as target:
            shutil.copyfileobj(source_handle, target)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, live)
        if os.name != "nt":
            live.chmod(0o600)
    except (OSError, ValueError) as exc:
        with suppress(OSError):
            temporary.unlink()
        raise BackupError("Unable to restore the vault backup.") from exc
    log_event(Event.RESTORE)
