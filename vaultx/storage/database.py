"""SQLite persistence for VaultX.

The database is stored in the user's application-data directory by default.
Tests patch ``DATABASE_PATH`` to use isolated temporary databases.
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess  # nosec B404 - required for fixed-argv ACL command
import sys
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Literal

from vaultx.core.audit import Event, log_event
from vaultx.crypto.constants import SQLITE_APPLICATION_ID, SQLITE_USER_VERSION
from vaultx.errors import UnsupportedVaultVersionError
from vaultx.storage.schema import V1_TABLES, V2_SCHEMA_STATEMENTS, V2_TABLES

FormatName = Literal["empty", "v1", "v2"]

_CONNECTION_PRAGMAS = (
    "PRAGMA secure_delete=ON",
    "PRAGMA foreign_keys=ON",
    "PRAGMA trusted_schema=OFF",
    "PRAGMA synchronous=FULL",
    "PRAGMA busy_timeout=10000",
)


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


def open_connection(path: Path) -> sqlite3.Connection:
    """Open a connection with the VaultX per-connection pragmas applied."""
    connection = sqlite3.connect(path, timeout=10)
    for pragma in _CONNECTION_PRAGMAS:
        connection.execute(pragma)
    return connection


def _prepare_path() -> Path:
    database_path = Path(DATABASE_PATH)
    _migrate_database_location_if_needed(database_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        with suppress(OSError):
            database_path.parent.chmod(0o700)
    return database_path


_WINDOWS_USER_RE = re.compile(r"^[\w .@-]{1,64}$")
_acl_tightened: set[Path] = set()


def _tighten_windows_acl(database_path: Path) -> None:
    """Best-effort removal of inherited Windows ACLs for the vault file."""
    if os.name != "nt":
        return
    try:
        resolved = database_path.resolve()
    except OSError:
        return
    if resolved in _acl_tightened or not resolved.exists():
        return
    username = os.environ.get("USERNAME", "")
    if not _WINDOWS_USER_RE.fullmatch(username):
        log_event(Event.LOCK)
        return
    command = [
        "icacls",
        str(resolved),
        "/inheritance:r",
        "/grant:r",
        f"{username}:(F)",
    ]
    try:
        result = subprocess.run(  # nosec B603 B607  # noqa: S603 - fixed argv
            command,
            check=False,
            capture_output=True,
        )
    except OSError:
        log_event(Event.LOCK)
        return
    if result.returncode != 0:
        log_event(Event.LOCK)
        return
    _acl_tightened.add(resolved)


def _restrict_file(database_path: Path) -> None:
    if os.name == "nt":
        _tighten_windows_acl(database_path)
        return
    if database_path.exists():
        with suppress(OSError):
            database_path.chmod(0o600)


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Yield a connection, committing on success and rolling back on error."""
    database_path = _prepare_path()
    connection = open_connection(database_path)
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
        _restrict_file(database_path)


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    """Yield a connection inside an immediate write transaction."""
    database_path = _prepare_path()
    connection = open_connection(database_path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
        _restrict_file(database_path)


def _table_exists(connection: sqlite3.Connection, name: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _table_has_rows(connection: sqlite3.Connection, name: str) -> bool:
    cursor = connection.cursor()
    try:
        return cursor.execute(
            f"SELECT 1 FROM {name} LIMIT 1"  # nosec B608  # noqa: S608
        ).fetchone() is not None
    except sqlite3.Error:
        return False


def detect_format(connection: sqlite3.Connection) -> FormatName:
    """Classify the database as empty, v1 or v2."""
    if _table_exists(connection, "vault_meta"):
        return "v2"
    for table in V1_TABLES:
        if _table_exists(connection, table) and _table_has_rows(connection, table):
            return "v1"
    return "empty"


def initialize_database() -> None:
    """Ensure the database file and its directory exist with tight permissions."""
    database_path = _prepare_path()
    connection = open_connection(database_path)
    connection.close()
    _restrict_file(database_path)


def _drop_if_empty(connection: sqlite3.Connection, name: str) -> None:
    if _table_exists(connection, name) and not _table_has_rows(connection, name):
        statement = f"DROP TABLE {name}"  # nosec B608  # noqa: S608
        connection.execute(statement)


def create_v2_schema(connection: sqlite3.Connection) -> None:
    """Create the v2 tables and identify the database as a VaultX vault."""
    for table in V1_TABLES:
        _drop_if_empty(connection, table)
    for statement in V2_SCHEMA_STATEMENTS:
        connection.execute(statement)
    connection.execute(
        f"PRAGMA application_id = {SQLITE_APPLICATION_ID}"  # noqa: S608
    )
    connection.execute(
        f"PRAGMA user_version = {SQLITE_USER_VERSION}"  # noqa: S608
    )


def check_database_file(path: Path) -> None:
    """Verify that ``path`` is an intact VaultX v2 database."""
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        raise UnsupportedVaultVersionError("Unsupported vault format.") from None
    try:
        application_id = connection.execute("PRAGMA application_id").fetchone()
        user_version = connection.execute("PRAGMA user_version").fetchone()
        if (
            application_id is None
            or int(application_id[0]) != SQLITE_APPLICATION_ID
            or user_version is None
            or int(user_version[0]) != SQLITE_USER_VERSION
        ):
            raise UnsupportedVaultVersionError("Unsupported vault format.")
        for table in V2_TABLES:
            if not _table_exists(connection, table):
                raise UnsupportedVaultVersionError("Unsupported vault format.")
        result = connection.execute("PRAGMA integrity_check").fetchone()
        if result is None or result[0] != "ok":
            raise UnsupportedVaultVersionError("Vault database is damaged.")
    except sqlite3.Error:
        raise UnsupportedVaultVersionError("Unsupported vault format.") from None
    finally:
        connection.close()


def backup_database(dest: Path) -> Path:
    """Copy the live database into ``dest`` using SQLite's backup API."""
    destination = Path(dest)
    destination.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(Path(DATABASE_PATH), timeout=10)
    try:
        target = sqlite3.connect(destination, timeout=10)
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()
    return destination
