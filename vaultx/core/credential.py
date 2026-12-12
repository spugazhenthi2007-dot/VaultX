
import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit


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

        if not isinstance(self.password, str):
            raise TypeError("Password must be a string.")
        if not self.password.strip():
            raise ValueError("Password cannot be empty.")

        for name in ("username", "url", "category", "notes"):
            value = getattr(self, name)

            if value is not None and not isinstance(value, str):
                raise TypeError(f"{name} must be a string or None.")

            if isinstance(value, str):
                setattr(self, name, value.strip() or None)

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
            parsed.port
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

        for tag in self.tags:
            if not isinstance(tag, str) or not tag.strip():
                raise ValueError("Tags must be non-empty strings.")

            validated.append(tag.strip())

        self.tags = validated

    @staticmethod
    def _generate_password(
        length=20,
        use_upper=True,
        use_lower=True,
        use_digits=True,
        use_symbols=True,
    ):
        from vaultx.core.generator import generate_password

        return generate_password(
            length=length,
            use_upper=use_upper,
            use_lower=use_lower,
            use_digits=use_digits,
            use_symbols=use_symbols,
        )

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
        **fields,
    ):
        """Create a credential with a securely generated password."""
        password = cls._generate_password(
            length,
            use_upper,
            use_lower,
            use_digits,
            use_symbols,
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
    ):
        """Generate a replacement password for this credential."""
        new_password = self._generate_password(
            length,
            use_upper,
            use_lower,
            use_digits,
            use_symbols,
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

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise TypeError("Credential data must be a dictionary.")

        allowed = {
            "service", "username", "password", "url",
            "category", "tags", "notes", "favorite",
        }

        unknown = set(data) - allowed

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
