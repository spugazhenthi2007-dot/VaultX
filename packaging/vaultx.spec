# PyInstaller one-folder build. The upx=False setting is the equivalent of
# --noupx for a spec-file build.
from pathlib import Path

project = Path(SPEC).parent.parent
wordlist = project / "vaultx" / "data" / "eff_large_wordlist.txt"
icon = project / "packaging" / "vaultx.ico"

a = Analysis(
    [str(project / "vaultx" / "__main__.py")],
    pathex=[str(project)],
    binaries=[],
    datas=[(str(wordlist), "vaultx/data")],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="VaultX",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(icon) if icon.exists() else None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="VaultX",
)
