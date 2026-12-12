"""Application services for the encrypted credential vault."""

import hmac
import json
from dataclasses import asdict, is_dataclass

from vaultx.core.authentication import (
    create_vault_key,
    unlock_vault_key,
    verify_master_password,
)
from vaultx.core.credential import Credential
from vaultx.crypto.encryption import (
    credential_aad,
    decrypt_data,
    encrypt_data,
)
from vaultx.crypto.legacy import decrypt_legacy_data
from vaultx.storage.credential_repository import (
    get_encrypted_credential_by_id,
    insert_encrypted_credential,
    update_encrypted_credential,
)
from vaultx.storage.database import (
    delete_credential,
    get_all_credentials,
    get_master_verifier,
    get_protected_dek,
    initialize_database,
    migrate_legacy_credentials,
    save_protected_dek,
)

ALLOWED_FIELDS = {
    "service", "username", "password", "url",
    "category", "tags", "notes", "favorite",
}


class VaultSession:
    """An unlocked vault session containing a mutable in-memory DEK buffer."""

    def __init__(self, dek: bytes):
        if not isinstance(dek, bytes) or len(dek) != 32:
            raise ValueError("Invalid vault data-encryption key.")
        self._dek = bytearray(dek)
        self._active = True

    def _get_key(self) -> bytes:
        if not self._active:
            raise PermissionError("Vault is locked.")
        return bytes(self._dek)

    def lock(self):
        for index in range(len(self._dek)):
            self._dek[index] = 0
        self._active = False

    @property
    def is_active(self) -> bool:
        return self._active


def _credential_dict(value):
    if isinstance(value, dict):
        value = Credential.from_dict(value)
    if not isinstance(value, Credential):
        raise TypeError("Expected a Credential or dictionary.")
    result = asdict(value) if is_dataclass(value) else value.to_dict()
    if set(result) - ALLOWED_FIELDS:
        raise ValueError("Credential contains unsupported fields.")
    return result


def _serialize_credential(data: dict) -> bytes:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _decrypt_record(record, dek: bytes) -> dict:
    credential_id, salt, nonce, ciphertext, created_at = record[:5]
    aad_version = record[5] if len(record) > 5 else 0
    if salt:
        raise RuntimeError("Legacy credential migration is required.")
    aad = credential_aad(credential_id) if aad_version == 1 else None
    plaintext = decrypt_data({"nonce": nonce, "ciphertext": ciphertext}, dek, aad)
    data = json.loads(plaintext.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid credential payload.")
    return {"id": credential_id, "data": data, "created_at": created_at}


def initialize_vault(master_password: str):
    initialize_database()
    if get_protected_dek() is not None:
        raise RuntimeError("Vault is already initialized.")
    if get_master_verifier() is not None:
        raise RuntimeError("Legacy vault detected. Unlock it to migrate.")
    protected_dek = create_vault_key(master_password)
    if not save_protected_dek(protected_dek):
        raise RuntimeError("Vault initialization failed.")


def _migrate_legacy_records(master_password: str, dek: bytes) -> int:
    def transform(record):
        credential_id, salt, nonce, ciphertext, _created_at, aad_version = record
        encrypted_record = {"salt": salt, "nonce": nonce, "ciphertext": ciphertext}
        if salt:
            plaintext = decrypt_legacy_data(encrypted_record, master_password)
        elif aad_version == 0:
            # Earlier DEK records were AES-GCM encrypted without row-bound AAD.
            plaintext = decrypt_data(
                {"nonce": nonce, "ciphertext": ciphertext}, dek
            ).decode("utf-8")
        else:
            raise ValueError("Unsupported credential encryption version.")

        decoded = json.loads(plaintext)
        if not isinstance(decoded, dict):
            raise ValueError("Invalid legacy credential payload.")
        encrypted = encrypt_data(
            plaintext.encode("utf-8"), dek, credential_aad(credential_id)
        )
        return encrypted

    return migrate_legacy_credentials(transform)


def unlock_vault(master_password: str) -> VaultSession:
    initialize_database()
    protected_dek = get_protected_dek()

    if protected_dek is None:
        verifier = get_master_verifier()
        if verifier is None:
            raise RuntimeError("Vault has not been initialized.")
        if not verify_master_password(master_password, verifier):
            raise ValueError("Incorrect master password.")
        protected_dek = create_vault_key(master_password)
        if not save_protected_dek(protected_dek):
            raise RuntimeError("Vault key migration failed.")

    dek = unlock_vault_key(master_password, protected_dek)
    _migrate_legacy_records(master_password, dek)
    return VaultSession(dek)


def save_credential(
    service,
    username=None,
    password=None,
    session=None,
    *,
    url=None,
    category=None,
    tags=None,
    notes=None,
    favorite=False,
):
    """Save one credential encrypted with the vault DEK and row-bound AAD."""
    if isinstance(service, (Credential, dict)):
        if session is None and isinstance(username, VaultSession):
            session = username
        data = _credential_dict(service)
    else:
        data = _credential_dict({
            "service": service,
            "username": username,
            "password": password,
            "url": url,
            "category": category,
            "tags": [] if tags is None else tags,
            "notes": notes,
            "favorite": favorite,
        })

    if session is None:
        raise TypeError("An unlocked vault session is required.")
    dek = session._get_key()
    return insert_encrypted_credential(_serialize_credential(data), dek)


def _load_full_credentials(session) -> list[dict]:
    dek = session._get_key()
    return [_decrypt_record(record, dek) for record in get_all_credentials()]


def _mask_credential(full_record: dict) -> dict:
    data = dict(full_record["data"])
    has_password = bool(data.pop("password", None))
    return {
        "id": full_record["id"],
        "data": data,
        "has_password": has_password,
        "created_at": full_record["created_at"],
    }


def load_credentials(session) -> list[dict]:
    """Return credential metadata only; password values are never included."""
    return [_mask_credential(record) for record in _load_full_credentials(session)]


def get_credential(credential_id, session):
    if isinstance(credential_id, bool) or not isinstance(credential_id, int) or credential_id <= 0:
        raise ValueError("Invalid credential ID.")
    record = get_encrypted_credential_by_id(credential_id)
    if record is None:
        return None
    return _mask_credential(_decrypt_record(record, session._get_key()))


def reveal_credential_password(
    credential_id: int,
    master_password: str,
    session: VaultSession,
) -> str:
    """Re-authenticate with the master password before revealing one secret."""
    session_key = session._get_key()
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password is required to reveal credentials.")
    protected_dek = get_protected_dek()
    if protected_dek is None:
        raise RuntimeError("Vault key is unavailable.")
    reauthenticated_key = unlock_vault_key(master_password, protected_dek)
    if not hmac.compare_digest(session_key, reauthenticated_key):
        raise PermissionError(
            "The unlocked session is no longer current. Lock and unlock the vault."
        )

    record = get_encrypted_credential_by_id(credential_id)
    if record is None:
        raise KeyError("Credential not found.")
    full_record = _decrypt_record(record, session_key)
    password = full_record["data"].get("password")
    if not isinstance(password, str):
        raise ValueError("Credential has no valid password.")
    return password


def edit_credential(credential_id, updates, session):
    dek = session._get_key()
    if isinstance(credential_id, bool) or not isinstance(credential_id, int) or credential_id <= 0:
        raise ValueError("Invalid credential ID.")

    encrypted_record = get_encrypted_credential_by_id(credential_id)
    if encrypted_record is None:
        return False
    existing = _decrypt_record(encrypted_record, dek)

    if isinstance(updates, Credential):
        updated_data = _credential_dict(updates)
    elif isinstance(updates, dict):
        if set(updates) - ALLOWED_FIELDS:
            raise ValueError("Credential contains unsupported fields.")
        updated_data = dict(existing["data"])
        updated_data.update(updates)
        updated_data = _credential_dict(updated_data)
    else:
        raise TypeError("Updates must be a Credential or dictionary.")

    return update_encrypted_credential(
        credential_id,
        _serialize_credential(updated_data),
        dek,
    )


def remove_credential(credential_id, session):
    session._get_key()
    if isinstance(credential_id, bool) or not isinstance(credential_id, int) or credential_id <= 0:
        raise ValueError("Invalid credential ID.")
    return delete_credential(credential_id)
