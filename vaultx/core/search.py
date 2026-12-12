from collections.abc import Iterable, Mapping

SEARCHABLE_FIELDS = (
    "service",
    "username",
    "url",
    "category",
)


def _normalize(value):
    return value.casefold().strip()


def search_credentials(
    credentials,
    query=None,
    *,
    category=None,
    tags=None,
    favorite=None,
    has_notes=None,
    favorites_only=False,
):
    """
    Search decrypted credential metadata in memory.

    Search is case-insensitive and supports partial matches over the
    service, username, URL, category and tag fields. Notes live in the
    encrypted secret tier and are never searchable.
    Multiple filters are combined using AND logic.
    All requested tags must match.
    Passwords are never included in search.
    """

    if isinstance(credentials, (str, bytes)):
        raise TypeError("Credentials must be an iterable of records.")

    if not isinstance(credentials, Iterable):
        raise TypeError("Credentials must be iterable.")

    if query is not None and not isinstance(query, str):
        raise TypeError("Query must be a string or None.")

    if category is not None and not isinstance(category, str):
        raise TypeError("Category must be a string or None.")

    if favorite is not None and type(favorite) is not bool:
        raise TypeError("Favorite must be a boolean or None.")

    if has_notes is not None and type(has_notes) is not bool:
        raise TypeError("has_notes must be a boolean or None.")

    if type(favorites_only) is not bool:
        raise TypeError("favorites_only must be a boolean.")

    if tags is None:
        requested_tags = set()
    else:
        if isinstance(tags, str) or not isinstance(tags, Iterable):
            raise TypeError("Tags must be an iterable of strings.")

        requested_tags = set()

        for tag in tags:
            if not isinstance(tag, str) or not tag.strip():
                raise ValueError("Invalid tag filter.")

            requested_tags.add(_normalize(tag))

    normalized_query = (
        _normalize(query) if query is not None else ""
    )

    query_terms = normalized_query.split()

    normalized_category = (
        _normalize(category) if category is not None else ""
    )

    results = []

    for record in credentials:
        if not isinstance(record, Mapping):
            raise ValueError("Invalid credential record.")

        data = record.get("data")

        if not isinstance(data, Mapping):
            raise ValueError("Invalid credential data.")

        # Build searchable content without accessing the password.
        searchable_values = []

        for field in SEARCHABLE_FIELDS:
            value = data.get(field)

            if value is None:
                continue

            if not isinstance(value, str):
                raise ValueError("Invalid searchable credential field.")

            searchable_values.append(_normalize(value))

        credential_tags = data.get("tags", [])

        if not isinstance(credential_tags, list):
            raise ValueError("Invalid credential tags.")

        normalized_credential_tags = set()

        for tag in credential_tags:
            if not isinstance(tag, str):
                raise ValueError("Invalid credential tag.")

            normalized_tag = _normalize(tag)
            normalized_credential_tags.add(normalized_tag)
            searchable_values.append(normalized_tag)

        credential_category = data.get("category")

        if credential_category is not None:
            if not isinstance(credential_category, str):
                raise ValueError("Invalid credential category.")

            credential_category = _normalize(credential_category)

        credential_favorite = data.get("favorite", False)

        if type(credential_favorite) is not bool:
            raise ValueError("Invalid favorite value.")

        credential_has_notes = data.get("has_notes", False)

        if type(credential_has_notes) is not bool:
            raise ValueError("Invalid has_notes value.")

        searchable_text = " ".join(searchable_values)

        if query_terms and not all(
            term in searchable_text for term in query_terms
        ):
            continue

        if (
            normalized_category
            and credential_category != normalized_category
        ):
            continue

        if not requested_tags.issubset(normalized_credential_tags):
            continue

        if (
            favorite is not None
            and credential_favorite != favorite
        ):
            continue

        if (
            has_notes is not None
            and credential_has_notes != has_notes
        ):
            continue

        if favorites_only and not credential_favorite:
            continue

        results.append(record)

    return results
