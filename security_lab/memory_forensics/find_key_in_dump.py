"""Scan a dump for AES-GCM keys that open a known record blob."""

from __future__ import annotations

import argparse
from pathlib import Path

from cryptography.exceptions import InvalidTag

from vaultx.crypto.record_crypto import open_sealed
from vaultx.errors import VaultIntegrityError


def scan(
    dump: bytes,
    nonce: bytes,
    ciphertext: bytes,
    purpose: bytes,
    vault_id: bytes,
    record_id: int,
    step: int,
) -> int | None:
    for offset in range(0, max(0, len(dump) - 32), max(1, step)):
        candidate = dump[offset : offset + 32]
        try:
            open_sealed(nonce, ciphertext, candidate, purpose, vault_id, record_id)
        except (ValueError, VaultIntegrityError):
            continue
        except (InvalidTag, TypeError, IndexError):
            continue
        return offset
    return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("dump", type=Path)
    parser.add_argument("--step", type=int, default=8)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--ciphertext", required=True)
    parser.add_argument("--vault-id", required=True)
    parser.add_argument("--record-id", type=int, required=True)
    parser.add_argument("--purpose", choices=("meta", "secret"), required=True)
    args = parser.parse_args()
    offset = scan(
        args.dump.read_bytes(),
        bytes.fromhex(args.nonce),
        bytes.fromhex(args.ciphertext),
        args.purpose.encode(),
        bytes.fromhex(args.vault_id),
        args.record_id,
        args.step,
    )
    print({"purpose": args.purpose, "offset": offset, "found": offset is not None})


if __name__ == "__main__":
    main()
