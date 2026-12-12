# VaultX architecture

VaultX is a local Tkinter desktop application. Browser integration is not
implemented.

```mermaid
flowchart LR
    UI[interfaces / Tkinter] --> CTRL[controller]
    CTRL --> CORE[core services and session]
    CORE --> CRYPTO[crypto primitives]
    CORE --> STORAGE[storage / SQLite]
    CRYPTO --> STORAGE
```

The display-independent controller is `vaultx/interfaces/controller.py`.
`core` contains credential, generator, health, backup, clipboard, settings,
and session behavior. `crypto` contains Argon2id, AES-GCM, HKDF, slots,
integrity, and migration-only legacy decoding. `storage` owns SQLite schema,
transactions, and migration.

## Key data flows

```mermaid
flowchart TD
    C[Create] --> P[Validate password and settings]
    P --> D[Generate random DEK and vault id]
    D --> S[Create password/recovery slots]
    S --> DB[Write v2 schema and integrity tag]
```

```mermaid
flowchart TD
    U[Unlock] --> K[Argon2id password KEK]
    K --> W[Open password slot]
    W --> I[Verify whole-vault HMAC]
    I --> M[Create active session with mutable DEK]
```

```mermaid
flowchart TD
    L[List/search] --> MM[Decrypt metadata blobs only]
    MM --> R[Return masked metadata]
    V[Reveal] --> A[Re-authenticate password]
    A --> SS[Decrypt requested secret blob]
```

```mermaid
flowchart TD
    E[Edit] --> TX[SQLite transaction]
    TX --> ENC[Encrypt changed meta/secret blobs]
    ENC --> WC[Increment write counter]
    WC --> TAG[Recompute integrity tag]
    TAG --> COMMIT[Commit atomically]
```

```mermaid
flowchart TD
    B[Backup] --> SNAP[SQLite online backup]
    SNAP --> VERIFY[Open, authenticate, verify integrity]
    VERIFY --> FILE[Restrictive backup file]
    REST[Restore] --> CHECK[Verify source with password/recovery key]
    CHECK --> SAFETY[Create live safety copy]
    SAFETY --> REPLACE[Atomic replacement]
```

## Transactions and integrity

Credential writes, deletion, counter updates, and tag updates are one
transaction. Reads authenticate the stored whole-vault tag before returning
records. Record AAD binds each ciphertext to its purpose, vault ID, and row
ID. See [CRYPTO_FORMAT.md](CRYPTO_FORMAT.md) for byte-level details.

## Settings

`auto_lock_minutes` controls inactivity locking; `lock_on_minimize` locks when
the window is minimized; `clipboard_clear_seconds` controls conditional
clipboard clearing; `default_password_length` sets generated password length;
`enable_breach_check` enables the optional k-anonymity range query;
`backup_keep_count` controls pruning; `auto_backup_on_lock` creates a backup
after writes; `block_screen_capture` requests Windows capture exclusion.
Settings are non-secret JSON written atomically next to the database.
