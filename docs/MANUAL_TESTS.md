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
