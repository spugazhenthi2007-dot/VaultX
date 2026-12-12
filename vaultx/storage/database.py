"""SQLite persistence for VaultX.

The database is stored in the user's application-data directory by default.
Tests can patch DATABASE_PATH to use isolated temporary databases.
"""

import os
import shutil
import sqlite3
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path


def _default_database_path() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "VaultX" / "vaultx.db"
        return Path.home() / "AppData" / "Local" / "VaultX" / "vaultx.db"

    base = os.environ.get("XDG_DATA_HOME")
    if base:
        return Path(base) / "vaultx" / "vaultx.db"
    return Path.home() / ".local" / "share" / "vaultx" / "vaultx.db"


DATABASE_PATH = _default_database_path()
_DEFAULT_DATABASE_PATH = DATABASE_PATH
_LEGACY_PROJECT_DATABASE_PATH = Path(__file__).resolve().parents[2] / "vaultx.db"


def _migrate_database_location_if_needed(database_path: Path) -> None:
    """Copy the previous project-root database to the user data directory once."""
    if database_path != _DEFAULT_DATABASE_PATH or database_path.exists():
        return
    legacy_path = _LEGACY_PROJECT_DATABASE_PATH
    if legacy_path == database_path or not legacy_path.is_file():
        return
    database_path.parent.mkdir(parents=True, exist_ok=True)
    # A copy is retained at the old location as a recovery fallback.
    shutil.copy2(legacy_path, database_path)
    if os.name != "nt":
        with suppress(OSError):
            database_path.chmod(0o600)


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    database_path = Path(DATABASE_PATH)
    _migrate_database_location_if_needed(database_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        with suppress(OSError):
            database_path.parent.chmod(0o700)

    connection = sqlite3.connect(database_path, timeout=10)
    try:
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
        if os.name != "nt" and database_path.exists():
            with suppress(OSError):
                database_path.chmod(0o600)


def initialize_database() -> None:
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                salt BLOB NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS vault_auth (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                password_hash TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS vault_key (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                version INTEGER NOT NULL,
                salt BLOB NOT NULL,
                nonce BLOB NOT NULL,
                wrapped_dek BLOB NOT NULL
            )
        """)

        # Additive migration: version 0 records were not bound to their row ID.
        columns = {
            row[1] for row in connection.execute(
                "PRAGMA table_info(credentials)"
            ).fetchall()
        }
        if "aad_version" not in columns:
            connection.execute(
                "ALTER TABLE credentials ADD COLUMN aad_version INTEGER NOT NULL DEFAULT 0"
            )


def save_protected_dek(protected_dek: dict) -> bool:
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT OR IGNORE INTO vault_key
                (id, version, salt, nonce, wrapped_dek)
            VALUES (1, ?, ?, ?, ?)
        """, (
            protected_dek["version"],
            protected_dek["salt"],
            protected_dek["nonce"],
            protected_dek["wrapped_dek"],
        ))
        return cursor.rowcount == 1


def get_protected_dek() -> dict | None:
    with get_connection() as connection:
        row = connection.execute("""
            SELECT version, salt, nonce, wrapped_dek
            FROM vault_key WHERE id = 1
        """).fetchone()
    if row is None:
        return None
    return {
        "version": row[0],
        "salt": row[1],
        "nonce": row[2],
        "wrapped_dek": row[3],
    }


def save_master_verifier(password_hash: str) -> bool:
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT OR IGNORE INTO vault_auth (id, password_hash)
            VALUES (1, ?)
        """, (password_hash,))
        return cursor.rowcount == 1


def get_master_verifier() -> dict | None:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT password_hash FROM vault_auth WHERE id = 1"
        ).fetchone()
    return {"password_hash": row[0]} if row else None


def add_credential(encrypted_data: dict) -> int:
    """Legacy/raw repository insertion retained for migration tests."""
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO credentials (salt, nonce, ciphertext)
            VALUES (?, ?, ?)
        """, (
            encrypted_data["salt"],
            encrypted_data["nonce"],
            encrypted_data["ciphertext"],
        ))
        if cursor.lastrowid is None:  # pragma: no cover - SQLite assigns ids
            raise RuntimeError("SQLite did not return a row id for the new credential.")
        return cursor.lastrowid


def get_all_credentials() -> list[tuple]:
    with get_connection() as connection:
        return connection.execute("""
            SELECT id, salt, nonce, ciphertext, created_at, aad_version
            FROM credentials ORDER BY id
        """).fetchall()


def delete_credential(credential_id: int) -> bool:
    with get_connection() as connection:
        cursor = connection.execute(
            "DELETE FROM credentials WHERE id = ?", (credential_id,)
        )
        return cursor.rowcount > 0


def migrate_legacy_credentials(transform: Callable[[tuple], dict]) -> int:
    """Atomically migrate legacy and unbound DEK records to AAD v1."""
    migrated_count = 0
    with get_connection() as connection:
        records = connection.execute("""
            SELECT id, salt, nonce, ciphertext, created_at, aad_version
            FROM credentials ORDER BY id
        """).fetchall()

        for record in records:
            credential_id, salt, nonce, ciphertext, created_at, aad_version = record
            if aad_version == 1:
                continue
            encrypted = transform(record)
            connection.execute("""
                UPDATE credentials
                SET salt = ?, nonce = ?, ciphertext = ?, aad_version = 1
                WHERE id = ?
            """, (
                b"", encrypted["nonce"], encrypted["ciphertext"], credential_id
            ))
            migrated_count += 1
    return migrated_count
