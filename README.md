# VaultX

VaultX is a local-first password generator and encrypted password vault. Its immediate workflow is:

1. Generate a random password.
2. Name it (for example, Gmail, GitHub, or Hack The Box).
3. Copy it to use in another application.
4. Save it encrypted in the local vault.
5. Browse saved account names while passwords remain hidden.
6. Re-enter the master password to reveal or copy a saved password.

VaultX does not require a cloud account and does not sync credentials to Google or another service.

## Requirements

- Python 3.11 or newer
- Windows: Python distribution with Tkinter enabled
- Dependencies from `requirements.txt`

## Setup on Windows

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m vaultx.main
```

## Reproducible installs

For development, install the tooling with:

```powershell
pip install -r requirements-dev.txt
```

To produce a hash-pinned lock file, the maintainer runs:

```powershell
pip-compile --generate-hashes -o requirements.lock requirements.txt
```

Users install the locked dependencies with:

```powershell
pip install --require-hashes -r requirements.lock
```

## Run tests

```powershell
python -m unittest discover -s tests -t . -v
```

## Storage location

On Windows, the database is stored under `%LOCALAPPDATA%\VaultX\vaultx.db`. On Linux/macOS it uses `$XDG_DATA_HOME/vaultx/vaultx.db` or `~/.local/share/vaultx/vaultx.db`.

The vault uses format v2. Argon2id derives a key-encryption key from the master password and wraps a random data-encryption key in a password slot; an optional recovery key wraps the same data-encryption key in a second slot. Credential metadata and secrets are stored in separately encrypted AES-256-GCM blobs, and a whole-vault HMAC tag detects deleted, reordered, or modified records.

Search covers service, username, URL, category and tags. Notes are part of the encrypted secret tier and are never searched or shown in credential lists.

## Important security notes

- Passwords are excluded from credential-list results and are revealed only after master-password re-authentication.
- Clipboard clearing is best-effort. VaultX clears the copied value after the configured timeout only when the clipboard still contains that same value; operating systems do not offer a portable atomic compare-and-clear clipboard operation.
- Python cannot guarantee complete zeroization of secrets in process memory.
- A forgotten master password can make the encrypted vault unrecoverable; store the one-time recovery key offline. Encrypted backup and restore are available from the application.
- This project has not undergone an independent security audit. Do not treat the current test suite as proof of production security.

## Current scope

The current milestone is a local desktop password vault. Chromium integration is a future milestone; other browser support is deferred.

The default passphrase generator uses the EFF large wordlist (CC BY 3.0 US), downloaded from https://www.eff.org/dice.
