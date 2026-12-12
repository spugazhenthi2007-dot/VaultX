"""Optional keyring-backed rollback detection.

Only a vault identifier and its highest observed write counter are stored in
the operating-system keyring. If ``keyring`` is unavailable or fails, this
feature is deliberately disabled rather than affecting vault availability.
"""

from __future__ import annotations

import json
from typing import Any

SERVICE_NAME = "VaultX"
ANCHOR_KEY = "anchor"


def _backend() -> Any | None:
    try:
        import keyring  # type: ignore[import-not-found]
    except ImportError:
        return None
    return keyring


def _read() -> dict[str, int]:
    backend = _backend()
    if backend is None:
        return {}
    try:
        value = backend.get_password(SERVICE_NAME, ANCHOR_KEY)
        decoded = json.loads(value) if isinstance(value, str) else {}
    except Exception:  # keyring backends vary; rollback support is best-effort
        return {}
    if not isinstance(decoded, dict):
        return {}
    return {
        key: item
        for key, item in decoded.items()
        if isinstance(key, str)
        and isinstance(item, int)
        and not isinstance(item, bool)
        and item >= 0
    }


def _write(anchors: dict[str, int]) -> None:
    backend = _backend()
    if backend is None:
        return
    try:
        backend.set_password(
            SERVICE_NAME,
            ANCHOR_KEY,
            json.dumps(anchors, sort_keys=True, separators=(",", ":")),
        )
    except Exception:  # keyring backends vary; rollback support is best-effort
        return


def check_anchor(vault_id: bytes, write_counter: int) -> bool:
    """Return True when the current counter is older than the stored anchor."""
    if not isinstance(vault_id, bytes) or not isinstance(write_counter, int):
        return False
    stored = _read().get(vault_id.hex())
    return stored is not None and write_counter < stored


def record_anchor(vault_id: bytes, write_counter: int) -> None:
    """Store the greatest counter observed for this vault."""
    if (
        not isinstance(vault_id, bytes)
        or isinstance(write_counter, bool)
        or not isinstance(write_counter, int)
        or write_counter < 0
    ):
        return
    anchors = _read()
    key = vault_id.hex()
    if write_counter > anchors.get(key, -1):
        anchors[key] = write_counter
        _write(anchors)


def anchor_warning_text() -> str:
    """Return the user-facing warning required for an older vault copy."""
    return (
        "This vault is older than the last one you opened. It may have been "
        "restored from a backup or tampered with."
    )
