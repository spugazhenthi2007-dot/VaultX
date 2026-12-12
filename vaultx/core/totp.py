"""RFC 4226/6238 HOTP and TOTP helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, unquote, urlsplit


def normalize_b32(text: str) -> str:
    if not isinstance(text, str):
        raise ValueError("TOTP secret must be text.")
    cleaned = "".join(text.split()).replace("-", "").upper()
    if not cleaned or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=" for char in cleaned):
        raise ValueError("Invalid TOTP secret.")
    cleaned = cleaned.rstrip("=")
    return cleaned + "=" * ((8 - len(cleaned) % 8) % 8)


def hotp(
    secret: bytes,
    counter: int,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    if not isinstance(secret, bytes) or not isinstance(counter, int) or counter < 0:
        raise ValueError("Invalid HOTP arguments.")
    if digits not in (6, 7, 8) or algorithm.casefold() not in (
        "sha1",
        "sha256",
        "sha512",
    ):
        raise ValueError("Invalid HOTP parameters.")
    digest = hmac.new(
        secret,
        struct.pack(">Q", counter),
        getattr(hashlib, algorithm.casefold()),
    ).digest()
    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    )
    return str(binary % (10**digits)).zfill(digits)


def totp(
    secret_b32: str,
    at: float | None = None,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    if isinstance(period, bool) or not 15 <= period <= 120:
        raise ValueError("Invalid TOTP period.")
    secret = base64.b32decode(normalize_b32(secret_b32), casefold=True)
    timestamp = time.time() if at is None else at
    return hotp(secret, int(timestamp // period), digits, algorithm)


def parse_otpauth_uri(uri: str) -> dict[str, object]:
    if not isinstance(uri, str):
        raise ValueError("Invalid otpauth URI.")
    parsed = urlsplit(uri)
    if parsed.scheme.casefold() != "otpauth" or parsed.netloc.casefold() != "totp":
        raise ValueError("Invalid otpauth URI.")
    query = parse_qs(parsed.query, keep_blank_values=True)
    secret_values = query.get("secret")
    if not secret_values or not secret_values[0]:
        raise ValueError("TOTP secret is required.")
    secret = normalize_b32(secret_values[0])
    algorithm = query.get("algorithm", ["SHA1"])[0].casefold()
    digits = int(query.get("digits", ["6"])[0])
    period = int(query.get("period", ["30"])[0])
    if algorithm not in ("sha1", "sha256", "sha512"):
        raise ValueError("Invalid TOTP algorithm.")
    if digits not in (6, 7, 8) or not 15 <= period <= 120:
        raise ValueError("Invalid TOTP parameters.")
    label = unquote(parsed.path.lstrip("/"))
    return {
        "label": label,
        "secret": secret,
        "digits": digits,
        "period": period,
        "algorithm": algorithm,
    }
