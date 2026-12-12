# Release packaging

The supported Windows artifact is a PyInstaller **one-folder** build. It is
built without a console window and without UPX:

```powershell
.\packaging\build.ps1
```

Before publishing, review and publish the SHA-256 hash of every output file.
Authenticode signing should be performed with the release certificate. An
unsigned executable can trigger Windows SmartScreen warnings; do not publish
an unsigned “portable” executable without its hashes.
