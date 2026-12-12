# VaultX Source Review and Cleanup Summary

The current security evidence is maintained in
[SECURITY_EVALUATION.md](SECURITY_EVALUATION.md).

## Changes made

- Added master-password re-authentication for individual credential reveal/copy.
- Changed credential listing/get operations to omit the password field; metadata remains available for searching and browsing.
- Added a local Tkinter application for vault creation/unlock, password generation, naming, copy, encrypted save, masked listing, re-authenticated reveal/copy, search, delete, and lock.
- Added best-effort clipboard clearing after 30 seconds, with a generation guard and conditional clear. The app also attempts conditional clear on lock/exit.
- Moved the default database location to Windows LocalAppData (or XDG data directory on Linux/macOS), with a one-time copy from the previous project-root database if the new location does not yet exist. The old database is retained as a fallback.
- Added `aad_version` as an additive SQLite schema migration and bound new AES-GCM credential ciphertext to its row ID via AAD.
- Added migration of legacy password-derived records and earlier unbound DEK records to the AAD-bound format.
- Separated retired password-based encryption into `vaultx/crypto/legacy.py`; the current encryption API accepts only bytes and a 32-byte DEK.
- Added missing credential model tests, clipboard tests, database-path tests, and migration/security coverage.
- Moved dependencies to root `requirements.txt`; replaced the accidental `README.md` directory with a real README; added `.gitignore`; fixed misspelled test filename and malformed `_init_.py` placeholders; removed Python caches and the bundled virtual environment from the source archive.
- Added architecture and threat-model documentation.
- Added v2 cryptographic format, release, packaging, and vulnerability-reporting
  documentation.

## Verification performed

- Full command: `python -m unittest discover -s tests -t . -v`
- Result: 270 tests passed, 1 skipped in the Phase 5 verification run.
- `compileall` succeeded for `vaultx` and `tests`.
- All 16 application modules imported successfully.
- Tkinter GUI smoke test passed under a virtual display: create vault, unlock, generate, save, and verify the saved list remains masked.

## Remaining limitations

- No independent security audit has been performed.
- Clipboard clearing is best-effort; generic desktop clipboards do not offer a portable atomic compare-and-clear operation.
- Python cannot guarantee complete zeroization of all immutable secret copies.
- Windows database-folder access relies on inherited LocalAppData ACLs; custom ACLs are not configured by this build.
- Backup and recovery are implemented, but backup files remain sensitive and
  must be protected like the live database.
- Chromium extension/native messaging is a future milestone and is not part of this desktop build. Firefox and other browsers remain deferred.
