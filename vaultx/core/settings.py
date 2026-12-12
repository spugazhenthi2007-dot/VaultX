"""Defensive, atomic JSON settings storage.

Settings never contain secrets and are never derived from the master password.
Loading is best-effort: a missing, unreadable or malformed file yields defaults
and individual invalid values are clamped or replaced by their default.
"""

from __future__ import annotations

import json
import os
from contextlib import suppress
from dataclasses import asdict, dataclass
from pathlib import Path

INT_RANGES: dict[str, tuple[int, int | None]] = {
    "auto_lock_minutes": (1, 120),
    "clipboard_clear_seconds": (5, 120),
    "default_password_length": (8, 128),
    "backup_keep_count": (1, 50),
    "last_backup_counter": (0, None),
}

BOOL_FIELDS = (
    "lock_on_minimize",
    "enable_breach_check",
    "auto_backup_on_lock",
    "block_screen_capture",
)


@dataclass(frozen=True)
class Settings:
    """User-visible application preferences."""

    auto_lock_minutes: int = 5
    lock_on_minimize: bool = True
    clipboard_clear_seconds: int = 30
    default_password_length: int = 24
    enable_breach_check: bool = False
    backup_keep_count: int = 5
    auto_backup_on_lock: bool = True
    block_screen_capture: bool = True
    last_backup_counter: int = 0

    def to_dict(self) -> dict:
        """Return a JSON-serializable copy of the settings."""
        return asdict(self)


def default_settings_path() -> Path:
    """Return ``settings.json`` next to the active database."""
    from vaultx.storage import database

    return Path(database.DATABASE_PATH).with_name("settings.json")


def _coerce_int(
    value: object,
    minimum: int,
    maximum: int | None,
) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < minimum:
        return minimum
    if maximum is not None and value > maximum:
        return maximum
    return value


def _decode(raw: str) -> dict:
    try:
        decoded = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        return {}
    return decoded if isinstance(decoded, dict) else {}


def load_settings(path: Path | str | None = None) -> Settings:
    """Load settings, never raising for missing or malformed input."""
    settings_path = Path(path) if path is not None else default_settings_path()
    try:
        raw = settings_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return Settings()

    data = _decode(raw)
    if not data:
        return Settings()

    values: dict[str, object] = {}
    for name, (minimum, maximum) in INT_RANGES.items():
        if name in data:
            coerced = _coerce_int(data[name], minimum, maximum)
            if coerced is not None:
                values[name] = coerced
    for name in BOOL_FIELDS:
        candidate = data.get(name)
        if isinstance(candidate, bool):
            values[name] = candidate
    return Settings(
        auto_lock_minutes=values.get(
            "auto_lock_minutes", Settings.auto_lock_minutes
        ),  # type: ignore[arg-type]
        lock_on_minimize=values.get(
            "lock_on_minimize", Settings.lock_on_minimize
        ),  # type: ignore[arg-type]
        clipboard_clear_seconds=values.get(
            "clipboard_clear_seconds", Settings.clipboard_clear_seconds
        ),  # type: ignore[arg-type]
        default_password_length=values.get(
            "default_password_length", Settings.default_password_length
        ),  # type: ignore[arg-type]
        enable_breach_check=values.get(
            "enable_breach_check", Settings.enable_breach_check
        ),  # type: ignore[arg-type]
        backup_keep_count=values.get(
            "backup_keep_count", Settings.backup_keep_count
        ),  # type: ignore[arg-type]
        auto_backup_on_lock=values.get(
            "auto_backup_on_lock", Settings.auto_backup_on_lock
        ),  # type: ignore[arg-type]
        block_screen_capture=values.get(
            "block_screen_capture", Settings.block_screen_capture
        ),  # type: ignore[arg-type]
        last_backup_counter=values.get(
            "last_backup_counter", Settings.last_backup_counter
        ),  # type: ignore[arg-type]
    )


def save_settings(
    settings: Settings,
    path: Path | str | None = None,
) -> None:
    """Atomically persist settings via a flushed temporary file."""
    if not isinstance(settings, Settings):
        raise TypeError("Expected a Settings instance.")
    settings_path = Path(path) if path is not None else default_settings_path()
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = settings_path.with_name(settings_path.name + ".tmp")
    text = json.dumps(settings.to_dict(), indent=2, sort_keys=True) + "\n"
    try:
        with open(temporary, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, settings_path)
        if os.name != "nt":
            with suppress(OSError):
                os.chmod(settings_path, 0o600)
    finally:
        with suppress(OSError):
            temporary.unlink()
