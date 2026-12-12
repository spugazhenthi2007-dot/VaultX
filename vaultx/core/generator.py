"""Secure password and passphrase generation helpers."""

from __future__ import annotations

import math
import secrets
import string
from collections.abc import Sequence
from pathlib import Path

AMBIGUOUS_CHARACTERS = "Il1O0o"
DEFAULT_SYMBOLS = string.punctuation
DEFAULT_WORDLIST = (
    Path(__file__).resolve().parents[1] / "data" / "eff_large_wordlist.txt"
)


def _character_class(
    *,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: str | None,
) -> list[tuple[str, str]]:
    classes: list[tuple[str, str]] = []
    if upper:
        classes.append(("uppercase", string.ascii_uppercase))
    if lower:
        classes.append(("lowercase", string.ascii_lowercase))
    if digits:
        classes.append(("digits", string.digits))
    if symbols is not None:
        classes.append(("symbols", symbols))
    return classes


def password_pool_size(
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    *,
    exclude_ambiguous: bool = False,
    exclude_chars: str = "",
    symbols: str | None = None,
) -> int:
    """Return the size of the effective character pool."""
    selected_symbols = DEFAULT_SYMBOLS if symbols is None else symbols
    classes = _character_class(
        upper=use_upper,
        lower=use_lower,
        digits=use_digits,
        symbols=selected_symbols if use_symbols else None,
    )
    excluded = set(exclude_chars)
    if exclude_ambiguous:
        excluded.update(AMBIGUOUS_CHARACTERS)
    pool: set[str] = set()
    for _name, characters in classes:
        pool.update(character for character in characters if character not in excluded)
    return len(pool)


def generate_password(
    length=16,
    use_upper=True,
    use_lower=True,
    use_digits=True,
    use_symbols=True,
    *,
    exclude_ambiguous: bool = False,
    exclude_chars: str = "",
    symbols: str | None = None,
) -> str:
    """Generate a password using ``secrets`` and a cryptographic shuffle."""
    if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= 256:
        raise ValueError("Password length must be between 1 and 256.")
    if not isinstance(exclude_chars, str):
        raise TypeError("Excluded characters must be a string.")
    selected_symbols = DEFAULT_SYMBOLS if symbols is None else symbols
    if not isinstance(selected_symbols, str):
        raise TypeError("Symbols must be a string or None.")
    excluded = set(exclude_chars)
    if exclude_ambiguous:
        excluded.update(AMBIGUOUS_CHARACTERS)

    classes: list[str] = []
    for _name, characters in _character_class(
        upper=use_upper,
        lower=use_lower,
        digits=use_digits,
        symbols=selected_symbols if use_symbols else None,
    ):
        remaining = "".join(character for character in characters if character not in excluded)
        if not remaining:
            raise ValueError("No characters left in a selected class.")
        classes.append(remaining)

    if not classes:
        raise ValueError("Select at least one character type.")
    if length < len(classes):
        raise ValueError("Length is too short for selected categories.")

    pool = "".join(classes)
    password = [secrets.choice(characters) for characters in classes]
    password.extend(secrets.choice(pool) for _ in range(length - len(password)))
    secrets.SystemRandom().shuffle(password)
    return "".join(password)


def _validate_words(words: int) -> None:
    if isinstance(words, bool) or not isinstance(words, int) or not 3 <= words <= 20:
        raise ValueError("Word count must be between 3 and 20.")


def _validate_wordlist(wordlist: Sequence[str]) -> list[str]:
    result = list(wordlist)
    if len(set(result)) != len(result):
        raise ValueError("Wordlist entries must be unique.")
    if any(
        not isinstance(word, str)
        or not 2 <= len(word) <= 12
        or not word.isascii()
        or not word.isalpha()
        for word in result
    ):
        raise ValueError("Wordlist entries must be ASCII letters of length 2 to 12.")
    return result


def load_wordlist(path: Path, *, min_words: int = 1024) -> list[str]:
    """Load an EFF tab-separated or one-word-per-line list."""
    if isinstance(min_words, bool) or not isinstance(min_words, int) or min_words < 1:
        raise ValueError("Minimum word count must be positive.")
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        raise FileNotFoundError(f"Wordlist file not found: {Path(path).name}") from None
    words: list[str] = []
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if "\t" in text:
            _number, text = text.split("\t", 1)
        words.append(text.strip())
    validated = _validate_wordlist(words)
    if len(validated) < min_words:
        raise ValueError("Wordlist does not contain enough valid words.")
    return validated


def generate_passphrase(
    words: int = 6,
    separator: str = "-",
    *,
    capitalize: bool = False,
    include_number: bool = False,
    wordlist: Sequence[str] | None = None,
) -> str:
    """Generate a passphrase from a validated word list."""
    _validate_words(words)
    if not isinstance(separator, str) or len(separator) > 5:
        raise ValueError("Separator must be at most 5 characters.")
    source = (
        load_wordlist(DEFAULT_WORDLIST)
        if wordlist is None
        else _validate_wordlist(wordlist)
    )
    if not source:
        raise ValueError("Wordlist cannot be empty.")
    selected = [secrets.choice(source) for _ in range(words)]
    if capitalize:
        selected = [word.capitalize() for word in selected]
    if include_number:
        selected.append(str(secrets.randbelow(10)))
    return separator.join(selected)


def estimate_entropy_bits(length: int, pool_size: int) -> float:
    """Return the theoretical upper-bound entropy ``length * log2(pool)``."""
    if length < 0 or pool_size <= 0:
        raise ValueError("Length and pool size must be positive.")
    return length * math.log2(pool_size)


def passphrase_entropy_bits(
    words: int,
    list_size: int,
    *,
    include_number: bool = False,
) -> float:
    """Return passphrase entropy, including one optional decimal digit."""
    _validate_words(words)
    if list_size <= 0:
        raise ValueError("Wordlist size must be positive.")
    entropy = estimate_entropy_bits(words, list_size)
    return entropy + (math.log2(10) if include_number else 0)


def strength_label(bits: float) -> str:
    """Map an entropy estimate to a simple user-facing strength label."""
    if bits < 40:
        return "Weak"
    if bits < 60:
        return "Fair"
    if bits < 80:
        return "Strong"
    return "Very strong"
