"""Process-lifetime single-instance lock file."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import IO

_handle: IO[bytes] | None = None


def default_lock_path() -> Path:
    """Return ``vaultx.lock`` next to the active database."""
    from vaultx.storage import database

    return Path(database.DATABASE_PATH).with_name("vaultx.lock")


def _lock(handle: IO[bytes]) -> None:
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(handle: IO[bytes]) -> None:
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def acquire(path: Path | str | None = None) -> bool:
    """Try to become the single running VaultX process."""
    global _handle
    if _handle is not None:
        return False
    lock_path = Path(path) if path is not None else default_lock_path()
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+b")  # noqa: SIM115 - kept open for process lifetime
    try:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\x00")
            handle.flush()
        handle.seek(0)
        _lock(handle)
    except OSError:
        handle.close()
        return False
    _handle = handle
    return True


def release() -> None:
    """Release the single-instance lock if this process holds it."""
    global _handle
    handle = _handle
    _handle = None
    if handle is None:
        return
    try:
        handle.seek(0)
        _unlock(handle)
    except OSError:
        pass
    finally:
        handle.close()
