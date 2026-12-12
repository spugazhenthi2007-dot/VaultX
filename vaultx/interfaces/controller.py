"""Display-independent application controller for VaultX."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from vaultx.core import manager
from vaultx.core.backup import create_backup, maybe_auto_backup, restore_backup
from vaultx.core.clipboard import copy_secret
from vaultx.core.credential import Credential
from vaultx.core.health import HealthReport, analyze_vault
from vaultx.core.importer import (
    ImportPreview,
    export_csv,
    import_credentials,
    parse_csv,
)
from vaultx.core.organization import organize_credentials
from vaultx.core.password_management import (
    change_master_password,
    create_or_replace_recovery_key,
    reset_master_password_with_recovery,
)
from vaultx.core.settings import (
    INT_RANGES,
    Settings,
    load_settings,
    save_settings,
)
from vaultx.errors import BackupError
from vaultx.interfaces.errors import UiError, to_ui_message


class VaultController:
    """The only GUI-facing object that calls core services."""

    def __init__(self, *, settings: Settings | None = None) -> None:
        self.session = None
        self.settings = settings or load_settings()

    def _call(self, function, *args, **kwargs):
        try:
            return function(*args, **kwargs)
        except UiError:
            raise
        except Exception as exc:
            raise UiError(to_ui_message(exc)) from None

    def vault_state(self) -> str:
        return self._call(manager.vault_state)

    def create_vault(self, password: str) -> str | None:
        recovery_key = self._call(manager.initialize_vault, password)
        self.session = self._call(manager.unlock_vault, password)
        return recovery_key

    def unlock(self, password: str) -> None:
        self.session = self._call(manager.unlock_vault, password)

    def unlock_recovery(self, text: str) -> None:
        self.session = self._call(manager.unlock_with_recovery_key, text)

    def lock(self) -> None:
        if self.session is not None and self.session.is_active:
            manager.record_session_anchor(self.session)
            try:
                from vaultx.storage import database, vault_store

                with database.get_connection() as connection:
                    header = vault_store.read_header(connection)
                if header is not None:
                    maybe_auto_backup(self.settings, header["write_counter"])
            except (BackupError, OSError):
                self.settings = load_settings()
            self.session.lock()
        self.session = None

    def _require_session(self):
        if self.session is None or not self.session.is_active:
            raise UiError("The vault is locked.")
        return self.session

    def list(self, filters: Mapping[str, object] | None = None) -> list[dict]:
        session = self._require_session()
        records = self._call(manager.load_credentials, session)
        values = dict(filters or {})
        return organize_credentials(records, **values)

    def save(self, credential: Credential | Mapping[str, object]) -> int:
        return self._call(
            manager.store_credential,
            (
                credential
                if isinstance(credential, Credential)
                else Credential.from_dict(dict(credential))
            ),
            self._require_session(),
        )

    def edit(self, credential_id: int, updates: Mapping[str, object]) -> None:
        self._call(
            manager.edit_credential,
            credential_id,
            dict(updates),
            self._require_session(),
        )

    def delete(self, credential_id: int) -> None:
        self._call(manager.remove_credential, credential_id, self._require_session())

    def reveal(self, credential_id: int, master_password: str) -> dict:
        return self._call(
            manager.reveal_credential_secrets,
            credential_id,
            master_password,
            self._require_session(),
        )

    def copy_password(self, credential_id: int, master_password: str):
        password = self._call(
            manager.reveal_credential_password,
            credential_id,
            master_password,
            self._require_session(),
        )
        return copy_secret(
            password,
            timeout_seconds=self.settings.clipboard_clear_seconds,
        )

    def copy_username(self, credential_id: int) -> str:
        record = self._call(
            manager.get_credential,
            credential_id,
            self._require_session(),
        )
        if record is None:
            raise UiError("Credential not found.")
        username = record["data"].get("username") or ""
        copy_secret(
            username,
            timeout_seconds=self.settings.clipboard_clear_seconds,
        )
        return username

    def change_password(self, current: str, replacement: str) -> None:
        self._call(
            change_master_password,
            current,
            replacement,
            self._require_session(),
        )

    def create_recovery_key(self, master_password: str) -> str:
        return self._call(
            create_or_replace_recovery_key,
            master_password,
            self._require_session(),
        )

    def reset_with_recovery(self, replacement: str) -> str:
        return self._call(
            reset_master_password_with_recovery,
            self._require_session(),
            replacement,
        )

    def update_settings(self, partial: Mapping[str, object]) -> Settings:
        values = self.settings.to_dict()
        for key, value in partial.items():
            if key not in values:
                continue
            if key in INT_RANGES:
                minimum, maximum = INT_RANGES[key]
                if (
                    isinstance(value, bool)
                    or not isinstance(value, int)
                ):
                    continue
                values[key] = max(minimum, value)
                if maximum is not None:
                    values[key] = min(maximum, values[key])
            elif key in (
                "lock_on_minimize",
                "enable_breach_check",
                "auto_backup_on_lock",
                "block_screen_capture",
            ) and isinstance(value, bool):
                values[key] = value
        candidate = Settings(**values)
        self.settings = candidate
        save_settings(candidate)
        return candidate

    def backup_now(self, destination: Path | None = None) -> Path:
        self._require_session()
        return self._call(create_backup, destination, settings=self.settings)

    def restore(
        self,
        source: Path,
        *,
        master_password: str | None = None,
        recovery_key: str | None = None,
    ) -> None:
        self._call(
            restore_backup,
            source,
            master_password=master_password,
            recovery_key=recovery_key,
        )

    def preview_import(self, source: Path) -> ImportPreview:
        existing = self.list()
        return self._call(parse_csv, source, existing)

    def import_preview(
        self,
        preview: ImportPreview,
        *,
        skip_duplicates: bool = True,
    ) -> int:
        return self._call(
            import_credentials,
            preview,
            self._require_session(),
            skip_duplicates=skip_duplicates,
        )

    def export(self, destination: Path, master_password: str) -> None:
        self._call(
            export_csv,
            destination,
            master_password,
            self._require_session(),
        )

    def health(
        self,
        master_password: str,
        *,
        check_breaches: bool = False,
        max_age_days: int = 365,
    ) -> HealthReport:
        return self._call(
            analyze_vault,
            self._require_session(),
            master_password,
            check_breaches=check_breaches,
            max_age_days=max_age_days,
        )
