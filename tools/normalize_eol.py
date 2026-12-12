"""Normalize repository text files to LF, UTF-8 without BOM, and one final newline."""

from __future__ import annotations

import os
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "__pycache__"}
TEXT_SUFFIXES = {".py", ".md", ".txt", ".toml", ".yml", ".yaml", ".cfg"}
UTF8_BOM = b"\xef\xbb\xbf"


def normalize_file(path: Path) -> bool:
    """Normalize one text file and report whether it changed."""
    original = path.read_bytes()
    data = original
    if data.startswith(UTF8_BOM):
        data = data[len(UTF8_BOM) :]
    data = data.replace(b"\r\n", b"\n")
    if data:
        data = data.rstrip(b"\n") + b"\n"
    if data != original:
        path.write_bytes(data)
        return True
    return False


def main() -> int:
    """Walk the repository and normalize every supported text file."""
    root = Path(__file__).resolve().parents[1]
    changed: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.suffix.lower() in TEXT_SUFFIXES and normalize_file(path):
                changed.append(path.relative_to(root).as_posix())
    for name in changed:
        print(name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
