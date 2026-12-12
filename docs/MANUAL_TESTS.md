# VaultX manual test checklist

Use disposable vaults and canary values only. Record OS, Python version, and
result for each release.

## First run and recovery

- [ ] Create a vault with a six-word-or-longer passphrase.
- [ ] Store the recovery key offline; verify it unlocks and permits a password change.
- [ ] Verify the old recovery key no longer unlocks after replacement.
- [ ] Generate both a random password and an EFF-wordlist passphrase.

## UI, auto-lock, and capture

- [ ] Lists/search show metadata only; passwords and notes remain hidden.
- [ ] Reveal/copy requires re-authentication and lock returns to the unlock screen.
- [ ] Idle timeout locks; the final warning appears.
- [ ] Minimize locking works when enabled.
- [ ] Enable capture protection and verify screen capture/sharing is blocked or black.
- [ ] Win+L, task switching, and closing the app do not leave a revealed value visible.

## Clipboard

- [ ] Copy a canary password and paste it during the configured window.
- [ ] Confirm it is conditionally cleared after timeout.
- [ ] Press Win+V and verify the password is not added to history where the
      platform supports the protection.
- [ ] Replace the clipboard before timeout and confirm VaultX does not clear
      the replacement.

## Backup, restore, and migration

- [ ] Use Backup now; verify the backup is a readable VaultX database.
- [ ] Restore only after both confirmation prompts and verify the safety copy.
- [ ] Open a copy of a previous-release v1 vault; verify automatic backup and
      identical records after migration.
- [ ] Test wrong password, damaged backup, and tampered record rejection.

## CSV and optional network feature

- [ ] Import malformed, duplicate, and formula-like CSV rows and review warnings.
- [ ] Export only after acknowledging plaintext output; protect/delete the file.
- [ ] Enable breach checking and confirm network failure is handled without
      blocking local vault use.

## Security lab and release hygiene

- [ ] Run the L1-L5 scripts in `security_lab/` against throw-away vaults only.
- [ ] Follow `security_lab/manual_checklist.md` for filesystem, thumbnails,
      logs, screenshots, and memory-dump review.
- [ ] Verify `python -m vaultx --version` and `vaultx --version`.
