# Changelog

All notable changes are documented here. The format follows Keep a Changelog.

## [0.2.0] - 2026-12-12

### Added

- Vault format v2 with Argon2id, split AES-GCM encryption, recovery key,
  row-bound AAD, padding buckets, and whole-vault integrity tags.
- Automatic v1 migration with a safety backup.
- Password and passphrase generation, tags/categories/favorites, search,
  health analysis, auto-lock, clipboard protection, CSV import/export,
  encrypted backup/restore, optional breach checking, and optional TOTP
  helper support.
- Settings, structured secret-free audit logging, GUI, security tests,
  fuzz targets, and the self-attack security lab.

### Changed

- Default storage moved to the platform application-data directory.
- Password reveal requires re-authentication; list/search APIs omit passwords.

### Removed

- Legacy password-based encryption from normal writes; it remains only in the
  migration path.

### Security

- See [SECURITY.md](SECURITY.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), and
  [SECURITY_EVALUATION.md](docs/SECURITY_EVALUATION.md).
