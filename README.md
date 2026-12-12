# VaultX

VaultX is a local-first desktop password generator and encrypted password
vault. It has no cloud account or credential synchronization.

## Features

- Cryptographically random passwords and EFF-wordlist passphrases
- Encrypted SQLite vault with separate metadata and secret encryption
- Tags, categories, favorites, search, and masked credential lists
- Recovery-key unlock and master-password replacement
- Verified backup and restore with a safety copy
- CSV import/export with injection warnings
- Password-health analysis and optional Have I Been Pwned range breach check
- Auto-lock, re-authenticated reveal, and best-effort clipboard clearing
- Optional TOTP helpers (RFC 4226/6238); the desktop flow does not yet expose
  a full TOTP enrollment UI

## Install

Python 3.11 or newer is required. Tkinter must also be installed. On Debian
or Ubuntu, install `python3-tk` and one clipboard provider (`xclip`, `xsel`,
or `wl-clipboard`).

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m vaultx --version
python -m vaultx
```

For a reproducible dependency install, use the checked-in hash-pinned lock:

```bash
pip install --require-hashes -r requirements.lock
```

To install the application command itself in a fresh environment:

```bash
pip install .
vaultx --version
```

## First run

Choose a master passphrase of at least six random words. Save the displayed
recovery key offline, then make a verified backup after adding important
records. The recovery key is not a replacement for a backup.

If the master password is forgotten, the recovery key can unlock the vault and
set a replacement password. Without both the master password and recovery key,
the data is unrecoverable by design.

The default database is `%LOCALAPPDATA%\VaultX\vaultx.db` on Windows and
`$XDG_DATA_HOME/vaultx/vaultx.db` (or `~/.local/share/vaultx/vaultx.db`) on
Linux/macOS. `--data-dir` is available for tests and portable, explicitly
chosen data locations.

## Security summary

At rest, the random data-encryption key is wrapped by Argon2id-derived
password and recovery slots. Credential metadata and secrets use separate
AES-256-GCM keys, fresh nonces, authenticated row binding, padding buckets,
and a whole-vault integrity tag. Passwords are omitted from list/search
results and require re-authentication to reveal.

This does not protect a compromised operating system, malware running as the
user, keyloggers, screenshots, an unlocked workstation, or every copy of a
secret in Python process memory. Clipboard clearing and screen-capture
blocking are best-effort platform features. No independent security audit has
been performed; see [the threat model](docs/THREAT_MODEL.md) and
[the security evaluation](docs/SECURITY_EVALUATION.md).

## Documentation

- [Cryptographic format](docs/CRYPTO_FORMAT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Manual tests](docs/MANUAL_TESTS.md)
- [Release checklist](docs/RELEASE_CHECKLIST.md)
- [Security policy](SECURITY.md)

No screenshots are shipped in this repository. Any future screenshots must
use canary data only. The bundled EFF large wordlist is attributed to the
Electronic Frontier Foundation and used under CC BY 3.0 US:
https://www.eff.org/dice
