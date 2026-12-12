
from vaultx.crypto.key_manager import unlock_dek, rewrap_dek
from vaultx.storage.database import get_connection, get_protected_dek


def change_master_password(
    current_password: str,
    new_password: str,
) -> bool:
    """Change the master password without changing the vault DEK."""

    if not isinstance(current_password, str) or not current_password:
        raise ValueError("Current master password is required.")

    if not isinstance(new_password, str) or not new_password.strip():
        raise ValueError("New master password cannot be empty.")

    if current_password == new_password:
        raise ValueError("New password must differ from the current password.")

    protected_dek = get_protected_dek()

    if protected_dek is None:
        raise RuntimeError("Vault has not been initialized.")

    # Authenticate using the existing password.
    dek = unlock_dek(current_password, protected_dek)

    # Protect the SAME DEK using the new password.
    replacement = rewrap_dek(dek, new_password)

    # Replace all protected-key fields in one transaction.
    with get_connection() as connection:
        cursor = connection.execute(
            """
            UPDATE vault_key
            SET version = ?,
                salt = ?,
                nonce = ?,
                wrapped_dek = ?
            WHERE id = 1
              AND version = ?
              AND salt = ?
              AND nonce = ?
              AND wrapped_dek = ?
            """,
            (
                replacement["version"],
                replacement["salt"],
                replacement["nonce"],
                replacement["wrapped_dek"],
                protected_dek["version"],
                protected_dek["salt"],
                protected_dek["nonce"],
                protected_dek["wrapped_dek"],
            ),
        )

        if cursor.rowcount != 1:
            raise RuntimeError(
                "Vault key changed during password update. Retry."
            )

    return True
