"""Credential value object with validation and tiered serialization."""

import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from vaultx.core.generator import generate_password

SERVICE_MAX = 200
USERNAME_MAX = 200
URL_MAX = 2048
CATEGORY_MAX = 64
NOTES_MAX = 10_000
TAG_MAX = 32
TAGS_MAX_COUNT = 20

CREDENTIAL_FIELDS = {
    "service",
    "username",
    "password",
    "url",
    "category",
    "tags",
    "notes",
    "favorite",
}


@dataclass
class Credential:
    service: str
    username: str | None = None
    password: str = field(default="", repr=False)
    url: str | None = None
    category: str | None = None
    tags: list[str] = field(default_factory=list)
    notes: str | None = None
    favorite: bool = False

    def __post_init__(self):
        self.validate()

    def validate(self):
        if not isinstance(self.service, str) or not self.service.strip():
            raise ValueError("Service name cannot be empty.")

        self.service = self.service.strip()
        if len(self.service) > SERVICE_MAX:
            raise ValueError("Service name is too long.")

        if not isinstance(self.password, str):
            raise TypeError("Password must be a string.")
        if not self.password.strip():
            raise ValueError("Password cannot be empty.")

        for name, limit in (
            ("username", USERNAME_MAX),
            ("category", CATEGORY_MAX),
            ("notes", NOTES_MAX),
        ):
            value = getattr(self, name)

            if value is not None and not isinstance(value, str):
                raise TypeError(f"{name} must be a string or None.")

            if isinstance(value, str):
                value = value.strip() or None
                if value is not None and len(value) > limit:
                    raise ValueError(f"{name} is too long.")
                setattr(self, name, value)

        if self.url is not None:
            if not isinstance(self.url, str):
                raise TypeError("url must be a string or None.")
            self.url = self.url.strip() or None
            if self.url is not None and len(self.url) > URL_MAX:
                raise ValueError("Website URL is too long.")

        self._validate_url()
        self._validate_tags()

        if type(self.favorite) is not bool:
            raise TypeError("Favorite must be a boolean.")

        return True

    def _validate_url(self):
        if self.url is None:
            return

        if any(character.isspace() for character in self.url):
            raise ValueError("Invalid website URL.")

        try:
            parsed = urlsplit(self.url)
            hostname = parsed.hostname
            _ = parsed.port
        except ValueError:
            raise ValueError("Invalid website URL.") from None

        if (
            parsed.scheme.lower() not in ("http", "https")
            or not parsed.netloc
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError("Invalid website URL.")

    def _validate_tags(self):
        if not isinstance(self.tags, list):
            raise TypeError("Tags must be a list.")

        validated = []
        seen = set()

        for tag in self.tags:
            if not isinstance(tag, str) or not tag.strip():
                raise ValueError("Tags must be non-empty strings.")

            cleaned = tag.strip()
            if len(cleaned) > TAG_MAX:
                raise ValueError("Tag is too long.")

            folded = cleaned.casefold()
            if folded in seen:
                continue
            seen.add(folded)
            validated.append(cleaned)

        if len(validated) > TAGS_MAX_COUNT:
            raise ValueError("Too many tags.")

        self.tags = validated

    @classmethod
    def with_generated_password(
        cls,
        service,
        *,
        length=20,
        use_upper=True,
        use_lower=True,
        use_digits=True,
        use_symbols=True,
        exclude_ambiguous=False,
        exclude_chars="",
        symbols=None,
        **fields,
    ):
        """Create a credential with a securely generated password."""
        password = generate_password(
            length=length,
            use_upper=use_upper,
            use_lower=use_lower,
            use_digits=use_digits,
            use_symbols=use_symbols,
            exclude_ambiguous=exclude_ambiguous,
            exclude_chars=exclude_chars,
            symbols=symbols,
        )

        return cls(
            service=service,
            password=password,
            **fields,
        )

    def regenerate_password(
        self,
        *,
        length=20,
        use_upper=True,
        use_lower=True,
        use_digits=True,
        use_symbols=True,
        exclude_ambiguous=False,
        exclude_chars="",
        symbols=None,
    ):
        """Generate a replacement password for this credential."""
        new_password = generate_password(
            length=length,
            use_upper=use_upper,
            use_lower=use_lower,
            use_digits=use_digits,
            use_symbols=use_symbols,
            exclude_ambiguous=exclude_ambiguous,
            exclude_chars=exclude_chars,
            symbols=symbols,
        )

        self.password = new_password
        self.validate()

        return new_password

    def to_dict(self):
        self.validate()

        return {
            "service": self.service,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "category": self.category,
            "tags": list(self.tags),
            "notes": self.notes,
            "favorite": self.favorite,
        }

    def to_meta_dict(self):
        """Return the non-secret fields stored in the meta blob."""
        self.validate()

        return {
            "service": self.service,
            "username": self.username,
            "url": self.url,
            "category": self.category,
            "tags": list(self.tags),
            "favorite": self.favorite,
            "has_notes": bool(self.notes),
        }

    def to_secret_dict(self):
        """Return the secret fields stored in the secret blob."""
        self.validate()

        return {
            "password": self.password,
            "notes": self.notes,
            "totp": None,
            "password_history": [],
        }

    @classmethod
    def from_parts(cls, meta, secret):
        """Rebuild a credential from decrypted meta and secret dictionaries."""
        if not isinstance(meta, dict) or not isinstance(secret, dict):
            raise TypeError("Credential parts must be dictionaries.")

        return cls(
            service=meta.get("service"),
            username=meta.get("username"),
            password=secret.get("password", ""),
            url=meta.get("url"),
            category=meta.get("category"),
            tags=meta.get("tags") or [],
            notes=secret.get("notes"),
            favorite=meta.get("favorite", False),
        )

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise TypeError("Credential data must be a dictionary.")

        unknown = set(data) - CREDENTIAL_FIELDS

        if unknown:
            raise ValueError(
                f"Unknown fields: {', '.join(sorted(unknown))}"
            )

        if "service" not in data or "password" not in data:
            raise ValueError("Service and password are required.")

        return cls(**data)

    def to_json(self):
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_json(cls, serialized):
        try:
            data = json.loads(serialized)
        except (TypeError, json.JSONDecodeError):
            raise ValueError("Invalid credential JSON.") from None

        return cls.from_dict(data)

    def serialize(self):
        return self.to_json()

    @classmethod
    def deserialize(cls, serialized):
        return cls.from_json(serialized)
