"""Find canary byte sequences in a process dump."""

from __future__ import annotations

import argparse
from pathlib import Path


def find_all(data: bytes, needle: bytes) -> list[int]:
    offsets = []
    start = 0
    while True:
        index = data.find(needle, start)
        if index < 0:
            return offsets
        offsets.append(index)
        start = index + 1


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("dump", type=Path)
    parser.add_argument("canary", nargs="+")
    args = parser.parse_args()
    data = args.dump.read_bytes()
    for canary in args.canary:
        hits = find_all(data, canary.encode()) + find_all(
            data, canary.encode("utf-16-le")
        )
        print(canary, len(hits), hits[:10])


if __name__ == "__main__":
    main()
