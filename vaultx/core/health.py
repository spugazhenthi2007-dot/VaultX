"""Password health analysis without returning secret values."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from vaultx.core.manager import load_credentials, reveal_credential_secrets
from vaultx.core.password_policy import evaluate_master_password


@dataclass(frozen=True)
class HealthReport:
    weak: list[int]
    reused: list[list[int]]
    old: list[int]
    breached: dict[int, int]
    missing_url: list[int]


def analyze_vault(
    session,
    master_password: str,
    *,
    check_breaches: bool = False,
    max_age_days: int = 365,
) -> HealthReport:
    """Analyze all records while keeping plaintext passwords out of the report."""
    records = load_credentials(session)
    weak: list[int] = []
    old: list[int] = []
    missing_url: list[int] = []
    breached: dict[int, int] = {}
    groups: dict[bytes, list[int]] = {}
    now = datetime.now(UTC)
    key = os.urandom(32)

    for record in records:
        credential_id = record["id"]
        data = record["data"]
        if not data.get("url"):
            missing_url.append(credential_id)
        updated = data.get("password_updated_at") or data.get("updated_at")
        if isinstance(updated, str):
            try:
                changed = datetime.fromisoformat(updated)
                if changed.tzinfo is None:
                    changed = changed.replace(tzinfo=UTC)
                if now - changed > timedelta(days=max_age_days):
                    old.append(credential_id)
            except ValueError:
                pass
        secret = reveal_credential_secrets(
            credential_id, master_password, session
        )
        password = secret.get("password", "")
        if not isinstance(password, str):
            continue
        result = evaluate_master_password(password)
        if len(password) < 12 or result.score < 3:
            weak.append(credential_id)
        fingerprint = hmac.new(
            key, password.encode("utf-8"), hashlib.sha256
        ).digest()
        groups.setdefault(fingerprint, []).append(credential_id)
        if check_breaches:
            from vaultx.core.breach_check import check_password

            count = check_password(password)
            if count:
                breached[credential_id] = count

    reused = [ids for ids in groups.values() if len(ids) > 1]
    return HealthReport(weak, reused, old, breached, missing_url)
