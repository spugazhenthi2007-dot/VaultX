# VaultX Threat Model

## Project scope

VaultX is a local-first desktop password generator and encrypted password vault. The current product stores credentials in local SQLite. Browser integration is a later Chromium-only milestone; other browsers are deferred.

## Assets

- Master password and derived key-encryption key (KEK)
- Random data-encryption key (DEK)
- Credential names, usernames, URLs, categories, notes and passwords
- SQLite database and backups
- Clipboard contents
- Unlocked session key material

## Threat actors and scenarios

- Someone obtains a copy of the SQLite database.
- Someone attempts offline guessing against a copied vault.
- An attacker modifies, truncates, or swaps encrypted database records.
- Malware running as the current user reads process memory or the clipboard.
- Another person uses the application while the vault is unlocked.
- A user accidentally copies a password and leaves it in the clipboard.

## Security goals

- Keep credential values encrypted at rest.
- Require the master password to unlock the DEK.
- Require master-password re-authentication for individual password reveal/copy.
- Keep passwords out of list/search results and normal UI listings.
- Authenticate ciphertext and bind each credential payload to its database row ID.
- Keep database files under the current user's application-data directory.
- Minimize clipboard exposure with conditional timed clearing.
- Keep credentials local; no cloud synchronization is part of the current scope.

## Implemented controls

- Argon2id-based KEK derivation.
- Random 256-bit DEK protected by AES-256-GCM.
- AES-256-GCM for credential payloads with fresh nonces.
- Credential row ID included as AES-GCM additional authenticated data (AAD).
- Additive database schema migration for AAD versioning and legacy record conversion.
- Password values omitted from listing APIs.
- Re-authentication before password reveal.
- Best-effort clipboard clearing only when the clipboard still contains the copied value.
- Failed authentication attempts are throttled as a speed bump for someone at
  the keyboard. This does not protect against offline attacks on a copied
  database; Argon2id and master-password strength provide that protection.
- Settings are defensively loaded and atomically saved without secret material.
- The application uses a process-lifetime single-instance lock and best-effort
  Windows file ACL tightening.
- Temporary-database unit and integration tests.

## Known limitations

- Python cannot guarantee complete zeroization of immutable key or password copies in process memory.
- Python cannot guarantee secret erasure from process memory; the security-lab
  memory-forensics test measures the real exposure.
- Clipboard clearing is best-effort; desktop operating systems do not provide a portable atomic compare-and-clear operation.
- A compromised operating-system account, keylogger, screen capture tool, or malware running as the user can access data while the vault is unlocked or after it is revealed.
- The database directory inherits the current user's Windows LocalAppData access controls; this project does not currently configure custom Windows ACLs.
- Backups and recovery are not yet implemented. Losing the master password can make the vault unrecoverable.
- The application has not undergone an independent security audit.
- Browser extension and native messaging integration are not implemented yet.

## Out of scope

- Cloud synchronization.
- Protection against a fully compromised host operating system.
- Firefox, Safari and non-Chromium browser support in the current milestone.

## Review status

This is a living threat model. Update it as the application, backup/recovery, and browser integration evolve.
