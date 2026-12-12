"""Credential-dialog validation helpers shared by add and edit screens."""

from __future__ import annotations

from vaultx.core.organization import parse_tags


def parse_dialog_tags(value: str) -> list[str]:
    return parse_tags(value)
