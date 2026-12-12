"""Master-password policy and strength evaluation using zxcvbn."""

from __future__ import annotations

from dataclasses import dataclass, field

from vaultx.errors import PolicyViolationError

MIN_MASTER_LENGTH = 12
MAX_MASTER_LENGTH = 1024
MIN_MASTER_SCORE = 3
_SCORE_INPUT_LENGTH = 100


@dataclass(frozen=True)
class PolicyResult:
    """The policy verdict for a candidate master password."""

    ok: bool
    score: int
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _load_zxcvbn():
    """Return the zxcvbn callable, or ``None`` when it is unavailable."""
    try:
        import zxcvbn as module  # type: ignore[import-untyped]
    except ImportError:
        return None
    return getattr(module, "zxcvbn", None)


def _character_classes(password: str) -> int:
    classes = 0
    if any("a" <= char <= "z" for char in password):
        classes += 1
    if any("A" <= char <= "Z" for char in password):
        classes += 1
    if any("0" <= char <= "9" for char in password):
        classes += 1
    if any(not char.isalnum() and not char.isspace() for char in password):
        classes += 1
    return classes


def _passes_fallback(password: str) -> bool:
    if len(password) >= 14 and _character_classes(password) >= 3:
        return True
    words = [word for word in password.split() if word]
    return len(words) >= 4 and all(len(word) >= 3 for word in words)


def evaluate_master_password(
    password: str,
    *,
    user_inputs: tuple[str, ...] = ("vaultx",),
) -> PolicyResult:
    """Evaluate a candidate master password without raising."""
    if not isinstance(password, str):
        return PolicyResult(False, 0, ["Master password must be text."])

    if not password.strip():
        return PolicyResult(False, 0, ["Master password cannot be empty."])

    errors: list[str] = []
    warnings: list[str] = []
    length = len(password)
    if length < MIN_MASTER_LENGTH:
        errors.append(
            f"Master password must be at least {MIN_MASTER_LENGTH} characters."
        )
    if length > MAX_MASTER_LENGTH:
        errors.append(
            f"Master password must be at most {MAX_MASTER_LENGTH} characters."
        )

    sample = password[:_SCORE_INPUT_LENGTH]
    evaluator = _load_zxcvbn()
    score = 0
    used_zxcvbn = False
    if evaluator is not None:
        try:
            result = evaluator(sample, user_inputs=list(user_inputs))
        except Exception:  # a broken scorer must not block vault creation
            result = None
        if isinstance(result, dict):
            used_zxcvbn = True
            raw_score = result.get("score")
            if isinstance(raw_score, int) and not isinstance(raw_score, bool):
                score = max(0, min(4, raw_score))
            feedback = result.get("feedback")
            if isinstance(feedback, dict):
                warning = feedback.get("warning")
                if isinstance(warning, str) and warning:
                    warnings.append(warning)
                suggestions = feedback.get("suggestions")
                if isinstance(suggestions, list):
                    warnings.extend(
                        item
                        for item in suggestions
                        if isinstance(item, str) and item
                    )

    if used_zxcvbn:
        if score < MIN_MASTER_SCORE:
            errors.append("This password is too easy to guess.")
    elif not _passes_fallback(password):
        errors.append(
            "Use at least 14 characters with 3 character types, "
            "or 4 words of 3+ characters."
        )
    else:
        score = max(score, MIN_MASTER_SCORE)

    return PolicyResult(not errors, score, errors, warnings)


def enforce_master_password(password: str) -> None:
    """Raise :class:`PolicyViolationError` when a password is unacceptable."""
    result = evaluate_master_password(password)
    if not result.ok:
        detail = result.errors[0] if result.errors else (
            "Master password does not meet the security policy."
        )
        raise PolicyViolationError(detail)
