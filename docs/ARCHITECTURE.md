# VaultX Architecture

## Current product

VaultX is currently a local desktop password generator and encrypted password vault. The intended user flow is Generate → Name → Copy → Save → Retrieve. Chromium browser integration is a later milestone and is not included in this build.

## Package boundaries

- `vaultx/core/`: credential model, vault session, credential operations, search, organization, password management, clipboard, and password generation.
- `vaultx/crypto/`: Argon2id KEK derivation, AES-256-GCM encryption, DEK wrapping, and isolated legacy decryption for migration only.
- `vaultx/storage/`: SQLite connections, schema upgrades, and credential repository operations.
- `vaultx/interfaces/`: Tkinter local desktop interface.
- `tests/`: unit, integration, and security tests using temporary databases.

## Key hierarchy

1. The user supplies a master password.
2. Argon2id derives a KEK using a random per-vault salt.
3. The KEK unwraps a random 256-bit DEK.
4. The DEK encrypts credential payloads with AES-256-GCM.
5. The wrapped DEK, salt, nonce, and ciphertext are stored in SQLite.

The master password is not stored. The DEK is held in a mutable bytearray in the active `VaultSession` and the session overwrites that buffer on lock as a best-effort measure; Python cannot guarantee zeroization of all copies.

## Credential storage and AAD

The complete credential payload (including name/service, username, password, URL, category, tags and notes) is serialized as UTF-8 JSON and encrypted. New records use the SQLite credential ID as AES-GCM additional authenticated data. This prevents an attacker from swapping ciphertext between rows without authentication failure. The `aad_version` schema field distinguishes the current AAD-bound format from older records that require migration.

Legacy password-based encryption is isolated in `crypto/legacy.py` and used only by the one-time migration path. The normal `crypto/encryption.py` API accepts bytes and a 32-byte DEK only.

## Password reveal

Credential listing methods remove the password field before returning results. The reveal operation unwraps the stored DEK again using the supplied master password, compares it with the active session key, and decrypts only the requested credential. Wrong passwords do not reveal the secret.

## Clipboard

Clipboard copying uses `pyperclip`. A daemon timer clears the clipboard after the configured interval only if it still contains the same value. A generation counter prevents an older VaultX timer from clearing a newer VaultX copy. The app also attempts to clear the last VaultX clipboard value on lock and exit. Clearing remains best-effort because general desktop clipboards do not expose a portable atomic compare-and-clear operation.

## Local storage

On Windows, SQLite is located in `%LOCALAPPDATA%\\VaultX\\vaultx.db`. On Linux/macOS it uses `$XDG_DATA_HOME/vaultx/vaultx.db` or `~/.local/share/vaultx/vaultx.db`. On first use, if the new location is absent but the previous project-root `vaultx.db` exists, VaultX copies it to the new location and retains the original as a fallback. On POSIX systems, the application attempts restrictive directory/file permissions; Windows relies on inherited user-specific LocalAppData ACLs.

## Not yet implemented

- Encrypted backup and recovery.
- Independent security audit and release hardening.
- Chromium extension and native messaging host.
- Firefox/Safari/other browsers (deferred).
