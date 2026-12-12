# VaultX manual security checks

## Auto-lock

1. Unlock a vault and leave it idle until the configured timeout.
2. Confirm the status bar warns during the final 30 seconds.
3. Confirm the vault locks and the unlock screen returns.
4. With minimize locking enabled, minimize the window and confirm it locks.

## Secure clipboard (Windows)

1. Copy a password from VaultX.
2. Press `Win+V`; the password must not appear in clipboard history.
3. Paste the password during the configured timeout.
4. Confirm the clipboard is empty after the timeout.

## Screen capture (optional Windows feature)

1. Enable screen-capture protection.
2. Capture the VaultX window or start screen sharing.
3. Confirm the protected window is black or excluded.

## Generator and recovery

1. Create a vault with the strength meter and use **Suggest passphrase**.
2. Verify the recovery key is displayed once and the new vault unlocks.
3. Use **Forgot password? Use recovery key**, set a replacement password,
   and confirm the old recovery key no longer works.

## Backup and restore

1. Use Backup now and verify the encrypted backup opens as a VaultX database.
2. Restore a backup only after the two replacement confirmations.
3. Confirm the safety copy is present beside the live database.

## CSV warnings

1. Import a CSV and review skipped rows and duplicate warnings.
2. Export only after acknowledging that the output is plaintext.
3. Confirm exported cells beginning with `=`, `+`, `-`, `@`, tab, or CR are
   prefixed with an apostrophe.
