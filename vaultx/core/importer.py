"""CSV import/export with bounded parsing and formula neutralization."""

from __future__ import annotations

import csv
import os
import re
from dataclasses import dataclass
from pathlib import Path

from vaultx.core.audit import Event, log_event
from vaultx.core.credential import Credential
from vaultx.core.manager import (
    load_credentials,
    reveal_credential_secrets,
    save_credentials_bulk,
)
from vaultx.errors import ImportFormatError

MAX_FILE_SIZE = 10 * 1024 * 1024
MAX_ROWS = 20_000
_HEADER_ALIASES = {
    "service": {"name", "title", "service", "site", "login_name"},
    "url": {"url", "login_uri", "website"},
    "username": {"username", "login_username", "user"},
    "password": {"password", "login_password"},
    "notes": {"note", "notes"},
    "category": {"folder", "category", "group"},
    "tags": {"tags", "labels"},
}


@dataclass(frozen=True)
class ImportPreview:
    total: int
    valid: list[Credential]
    skipped: list[tuple[int, str]]
    duplicates: list[int]


def _mapping(headers: list[str]) -> dict[str, str]:
    normalized = {header.strip().casefold(): header for header in headers}
    result = {}
    for field, aliases in _HEADER_ALIASES.items():
        match = next((normalized[item] for item in aliases if item in normalized), None)
        if match is not None:
            result[field] = match
    if "service" not in result or "password" not in result:
        raise ImportFormatError("CSV headers do not contain required fields.")
    return result


def _tags(value: str) -> list[str]:
    return [item.strip() for item in re.split(r"[;,]", value) if item.strip()]


def parse_csv(
    path: Path,
    existing: list[dict] | None = None,
) -> ImportPreview:
    """Parse a bounded CSV and return valid candidates plus safe row errors."""
    source = Path(path)
    try:
        if source.stat().st_size > MAX_FILE_SIZE:
            raise ImportFormatError("CSV file is too large.")
        with source.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle, dialect="excel")
            if reader.fieldnames is None:
                raise ImportFormatError("CSV file has no header.")
            mapping = _mapping(list(reader.fieldnames))
            valid: list[Credential] = []
            skipped: list[tuple[int, str]] = []
            total = 0
            for row_number, row in enumerate(reader, start=2):
                total += 1
                if total > MAX_ROWS:
                    raise ImportFormatError("CSV file contains too many rows.")
                try:
                    candidate = Credential(
                        service=(row.get(mapping["service"]) or ""),
                        username=(
                            row.get(mapping["username"]) or None
                            if "username" in mapping
                            else None
                        ),
                        password=row.get(mapping["password"]) or "",
                        url=(
                            row.get(mapping["url"]) or None
                            if "url" in mapping
                            else None
                        ),
                        notes=(
                            row.get(mapping["notes"]) or None
                            if "notes" in mapping
                            else None
                        ),
                        category=(
                            row.get(mapping["category"]) or None
                            if "category" in mapping
                            else None
                        ),
                        tags=_tags(row.get(mapping["tags"]) or "")
                        if "tags" in mapping
                        else [],
                    )
                except (TypeError, ValueError) as exc:
                    skipped.append((row_number, str(exc)))
                    continue
                valid.append(candidate)
    except FileNotFoundError:
        raise ImportFormatError("CSV file was not found.") from None
    except UnicodeError:
        raise ImportFormatError("CSV file encoding is invalid.") from None
    duplicates: list[int] = []
    seen: set[tuple[str, str, str]] = set()
    for index, candidate in enumerate(valid):
        host = ""
        if candidate.url:
            from urllib.parse import urlsplit

            host = (urlsplit(candidate.url).hostname or "").casefold()
        key = (candidate.service.casefold(), (candidate.username or "").casefold(), host)
        if key in seen:
            duplicates.append(index)
        seen.add(key)
        if existing:
            for record in existing:
                data = record.get("data", {})
                existing_url = str(data.get("url") or "")
                existing_host = ""
                if existing_url:
                    from urllib.parse import urlsplit

                    existing_host = (
                        urlsplit(existing_url).hostname or ""
                    ).casefold()
                if (
                    str(data.get("service", "")).casefold(),
                    str(data.get("username") or "").casefold(),
                    existing_host,
                ) == key:
                    duplicates.append(index)
                    break
    return ImportPreview(total, valid, skipped, sorted(set(duplicates)))


def import_credentials(
    preview: ImportPreview,
    session,
    *,
    skip_duplicates: bool = True,
) -> int:
    """Import candidates atomically through the bulk save service."""
    candidates = (
        [
            candidate
            for index, candidate in enumerate(preview.valid)
            if not skip_duplicates or index not in set(preview.duplicates)
        ]
    )
    if not candidates:
        return 0
    ids = save_credentials_bulk(candidates, session)
    log_event(Event.IMPORT)
    return len(ids)


def _safe_csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def export_csv(dest: Path, master_password: str, session) -> None:
    """Export plaintext CSV after re-authentication."""
    records = load_credentials(session)
    rows = []
    for record in records:
        secret = reveal_credential_secrets(record["id"], master_password, session)
        data = record["data"]
        rows.append(
            [
                data.get("service"),
                data.get("url"),
                data.get("username"),
                secret.get("password"),
                secret.get("notes"),
                data.get("category"),
                ",".join(data.get("tags") or []),
            ]
        )
    destination = Path(dest)
    with destination.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["name", "url", "username", "password", "note", "folder", "tags"])
        writer.writerows([[_safe_csv_cell(item) for item in row] for row in rows])
        handle.flush()
        os.fsync(handle.fileno())
    if os.name != "nt":
        destination.chmod(0o600)
    log_event(Event.EXPORT)


def shred_file(path: Path) -> bool:
    """Overwrite once and delete; this is best-effort on modern storage."""
    target = Path(path)
    try:
        size = target.stat().st_size
        with target.open("r+b") as handle:
            handle.write(b"\x00" * size)
            handle.flush()
            os.fsync(handle.fileno())
        target.unlink()
        return True
    except OSError:
        return False
