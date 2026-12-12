$ErrorActionPreference = "Stop"

# The spec sets upx=False; PyInstaller rejects --noupx when a spec file is
# supplied, so the no-UPX policy is encoded in the spec itself.
python -m PyInstaller --clean --noconfirm packaging/vaultx.spec

$dist = Resolve-Path "dist\VaultX"
Get-ChildItem -Path $dist -Recurse -File | Get-FileHash -Algorithm SHA256 |
    ForEach-Object { "$($_.Hash)  $($_.Path)" }
