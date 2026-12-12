"""Opt-in Have I Been Pwned range API integration."""

from __future__ import annotations

import hashlib
import time
from urllib.error import URLError
from urllib.request import Request, urlopen

API_HOST = "https://api.pwnedpasswords.com/range/"
_last_request = 0.0


def parse_range_response(body: str, suffix: str) -> int:
    """Parse a range response and return the matching breach count."""
    wanted = suffix.upper()
    for line in body.splitlines():
        if ":" not in line:
            continue
        candidate, count = line.strip().split(":", 1)
        try:
            parsed = int(count)
        except ValueError:
            continue
        if candidate.upper() == wanted and parsed > 0:
            return parsed
    return 0


def check_password(password: str, *, version: str = "0.2.0") -> int | None:
    """Return a breach count, or None when the network result is unknown."""
    global _last_request
    digest = hashlib.sha1(
        password.encode("utf-8"), usedforsecurity=False
    ).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    wait = 1.6 - (time.monotonic() - _last_request)
    if wait > 0:
        time.sleep(wait)
    request = Request(  # noqa: S310
        API_HOST + prefix,
        headers={
            "Add-Padding": "true",
            "User-Agent": f"VaultX/{version}",
        },
    )
    try:
        with urlopen(request, timeout=10) as response:  # nosec B310  # noqa: S310
            body = response.read().decode("utf-8", errors="replace")
        _last_request = time.monotonic()
        return parse_range_response(body, suffix)
    except (OSError, URLError, TimeoutError, ValueError):
        return None
