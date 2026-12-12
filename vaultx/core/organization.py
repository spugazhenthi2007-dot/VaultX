from collections.abc import Mapping

from vaultx.core.search import search_credentials

VALID_SORT_FIELDS = {
    "service",
    "username",
    "category",
    "created_at",
    "updated_at",
    "favorite",
    "id",
}


def _get_data(record):
    if not isinstance(record, Mapping):
        raise ValueError("Invalid credential record.")

    data = record.get("data")

    if not isinstance(data, Mapping):
        raise ValueError("Invalid credential data.")

    return data


def get_categories(credentials):
    """Return unique non-empty categories."""
    categories = {}

    for record in credentials:
        category = _get_data(record).get("category")

        if category is None:
            continue

        if not isinstance(category, str):
            raise ValueError("Invalid credential category.")

        category = category.strip()

        if category:
            categories.setdefault(category.casefold(), category)

    return sorted(categories.values(), key=str.casefold)


def get_tags(credentials):
    """Return unique tags across all credentials."""
    unique_tags = {}

    for record in credentials:
        tags = _get_data(record).get("tags", [])

        if not isinstance(tags, list):
            raise ValueError("Invalid credential tags.")

        for tag in tags:
            if not isinstance(tag, str) or not tag.strip():
                raise ValueError("Invalid credential tag.")

            tag = tag.strip()
            unique_tags.setdefault(tag.casefold(), tag)

    return sorted(unique_tags.values(), key=str.casefold)


def organize_credentials(
    credentials,
    *,
    category=None,
    tags=None,
    favorite=None,
    has_notes=None,
    favorites_only=False,
    query=None,
    sort_by="service",
    descending=False,
    favorites_first=False,
):
    """
    Filter and sort decrypted credential metadata records.

    Supported sort fields: service, username, category, created_at,
    updated_at, favorite and id.
    """

    if sort_by not in VALID_SORT_FIELDS:
        raise ValueError(f"Unsupported sort field: {sort_by}")

    if type(descending) is not bool:
        raise TypeError("descending must be a boolean.")

    if type(favorites_first) is not bool:
        raise TypeError("favorites_first must be a boolean.")

    records = search_credentials(
        credentials,
        query,
        category=category,
        tags=tags,
        favorite=favorite,
        has_notes=has_notes,
        favorites_only=favorites_only,
    )

    def sort_key(record):
        data = _get_data(record)

        if sort_by == "id":
            value = record.get("id")

            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError("Invalid credential ID.")

            return value

        if sort_by == "favorite":
            value = data.get("favorite", False)

            if type(value) is not bool:
                raise ValueError("Invalid favorite value.")

            return value

        if sort_by in ("created_at", "updated_at"):
            value = (
                record.get("created_at")
                if sort_by == "created_at"
                else data.get("updated_at")
            )
        else:
            value = data.get(sort_by)

        if value is None:
            return ""

        if not isinstance(value, str):
            raise ValueError(f"Invalid {sort_by} value.")

        return value.casefold()

    records = sorted(
        records,
        key=sort_key,
        reverse=descending,
    )

    if favorites_first:
        for record in records:
            favorite = _get_data(record).get("favorite", False)

            if type(favorite) is not bool:
                raise ValueError("Invalid favorite value.")

        records.sort(
            key=lambda record: not _get_data(record).get(
                "favorite", False
            )
        )

    return records
