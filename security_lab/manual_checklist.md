# Manual security checklist

- [ ] Password fields are masked everywhere.
- [ ] Reveal windows close automatically and on lock.
- [ ] Alt-Tab/taskbar thumbnails do not expose secrets.
- [ ] Screenshots and screen sharing show protected windows black.
- [ ] Minimize and Win+L lock the vault.
- [ ] No secret appears in recent files or temporary import/export files.
- [ ] Database and backups are readable only by the current user.
- [ ] `vaultx.log` contains only event names and IDs.
- [ ] `pip-audit` is clean and hashes are verified in a fresh environment.
