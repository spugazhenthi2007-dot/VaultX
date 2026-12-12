"""SQL DDL for the VaultX vault format v2."""

VAULT_META_TABLE = """
CREATE TABLE IF NOT EXISTS vault_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  format_version INTEGER NOT NULL,
  vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
  write_counter INTEGER NOT NULL DEFAULT 0,
  integrity_tag BLOB NOT NULL CHECK (length(integrity_tag) = 32),
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
)
"""

KEY_SLOTS_TABLE = """
CREATE TABLE IF NOT EXISTS key_slots (
  slot_id INTEGER PRIMARY KEY AUTOINCREMENT,
  slot_type TEXT NOT NULL CHECK (slot_type IN ('password','recovery')),
  kdf_name TEXT NOT NULL,
  kdf_time_cost INTEGER NOT NULL,
  kdf_memory_kib INTEGER NOT NULL,
  kdf_parallelism INTEGER NOT NULL,
  salt BLOB NOT NULL,
  nonce BLOB NOT NULL,
  wrapped_dek BLOB NOT NULL,
  created_at TEXT NOT NULL
)
"""

UNIQUE_SLOT_TYPE_INDEX = """
CREATE UNIQUE INDEX IF NOT EXISTS ux_slot_type ON key_slots(slot_type)
"""

RECORDS_TABLE = """
CREATE TABLE IF NOT EXISTS records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  meta_nonce BLOB NOT NULL,
  meta_ct BLOB NOT NULL,
  secret_nonce BLOB NOT NULL,
  secret_ct BLOB NOT NULL
)
"""

V2_SCHEMA_STATEMENTS = (
    VAULT_META_TABLE,
    KEY_SLOTS_TABLE,
    UNIQUE_SLOT_TYPE_INDEX,
    RECORDS_TABLE,
)

V2_TABLES = ("vault_meta", "key_slots", "records")
V1_TABLES = ("credentials", "vault_key", "vault_auth")
