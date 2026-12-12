# VaultX v2 cryptographic format

This document is normative for `format_version = 2`. Multi-byte integers in
cryptographic encodings are unsigned big-endian unless stated otherwise.

## Constants and labels

| Name | Value |
|---|---|
| `FORMAT_VERSION` | `2` |
| `KEY_LENGTH` | 32 bytes |
| `NONCE_LENGTH` | 12 bytes |
| `SALT_LENGTH` | 16 bytes |
| `VAULT_ID_LENGTH` | 16 bytes |
| `PAD_BUCKET` | 256 bytes |
| `MAX_PLAINTEXT` | 1,000,000 bytes per blob |
| `LABEL_META` | `VaultX/v2/meta-key` |
| `LABEL_SECRET` | `VaultX/v2/secret-key` |
| `LABEL_INTEGRITY` | `VaultX/v2/integrity-key` |
| `LABEL_RECOVERY_KEK` | `VaultX/v2/recovery-kek` |
| `AAD_SLOT` | `VaultX/v2/slot|` |
| `AAD_RECORD` | `VaultX/v2/record|` |
| `AAD_INTEGRITY` | `VaultX/v2/integrity|` |

## Key hierarchy

```text
master password --NFKC/UTF-8--> Argon2id(KDF salt, parameters) --> password KEK
password KEK --AES-256-GCM--> DEK (random 32 bytes)
recovery key --HKDF-SHA256--> recovery KEK --AES-256-GCM--> same DEK
DEK --HKDF-SHA256(salt=vault_id, label)--> meta key
                                             secret key
                                             integrity key
```

The recovery key is 32 random bytes encoded as Base32 plus a two-byte
`SHA-256("VaultX/v2/recovery-check" || raw_key)` checksum. The displayed form
is uppercase Base32 without padding, split into groups of five characters.

## SQLite and key slots

The `vault_meta` row contains `format_version`, the 16-byte `vault_id`, a
monotonic `write_counter`, a 32-byte `integrity_tag`, authentication throttle
fields, and `created_at`. `key_slots` contains one password slot and, when
enabled, one recovery slot:

```text
slot_type TEXT
kdf_name TEXT
kdf_time_cost INTEGER
kdf_memory_kib INTEGER
kdf_parallelism INTEGER
salt BLOB (16 bytes)
nonce BLOB (12 bytes)
wrapped_dek BLOB (AES-GCM ciphertext plus 16-byte tag)
```

Password-slot AAD is:
`AAD_SLOT || vault_id || "|" || slot_type || "|" ||
ascii(kdf_name:time_cost:memory_kib:parallelism)`.
The recovery slot uses `hkdf-sha256:0:0:0` in that final parameter field.

Argon2id parameters are stored in the slot and accepted only when
`1 <= time_cost <= 10`, `1 <= parallelism <= 16`, and
`8 * parallelism <= memory_kib <= 1,048,576`. Password input is non-empty
after stripping whitespace and is NFKC-normalized.

## Records and encryption

Each row in `records` has:

```text
id INTEGER
meta_nonce BLOB (12)
meta_ct BLOB
secret_nonce BLOB (12)
secret_ct BLOB
```

The record AAD is:
`AAD_RECORD || purpose || "|" || vault_id || "|" || uint64_be(record_id)`,
where `purpose` is exactly `meta` or `secret`. AES-256-GCM encrypts padded
plaintext with a fresh 12-byte nonce. Padding is
`uint32_be(original_length) || JSON_UTF8 || zero bytes` to the next 256-byte
boundary; a zero-length body still occupies one bucket.

The meta JSON fields are `service`, `username`, `url`, `category`, `tags`,
`favorite`, and `has_notes`. The secret JSON fields are `password`, `notes`,
`totp`, and `password_history`. JSON is compact UTF-8 with non-ASCII preserved.
The secret and metadata blobs are independently encrypted.

## Integrity and migration

For every row, compute `SHA-256(uint32_be(len(part)) || part)` over each of
`meta_nonce`, `meta_ct`, `secret_nonce`, and `secret_ct`, in that order. The
whole-vault tag is HMAC-SHA256 under the integrity key over
`AAD_INTEGRITY || vault_id || uint64_be(write_counter)`, followed by sorted
`uint64_be(record_id) || row_digest` entries. Tag comparison is constant-time.

Older v1 databases are recognized and migrated with a safety backup. Legacy
password-derived encryption is isolated to the migration path; new v2 writes
use the DEK and row-bound AAD. A migration must never silently discard the
source database.

## Versioning policy

`format_version` is bumped for any incompatible change to table meaning,
cryptographic algorithms, key derivation semantics, AAD, padding, encoding, or
the interpretation of an existing byte. Additive, backward-compatible
metadata may use a migration without changing the version only when old
readers can safely ignore it. Every version bump requires a migration plan,
fixture, backup behavior, and updated interoperability documentation.
