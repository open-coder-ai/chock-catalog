"""A waiver for files without comments: a top-level `"chock:allow"` key naming a rule and the value reviewed."""

from __future__ import annotations

import re

from devenv.parse import UnreadableError, json_value

KEY = "chock:allow"
_JSON = re.compile(r"\.(?:json|jsonc|code-workspace|kiro\.hook)$")


def is_json(path: str) -> bool:
    return bool(_JSON.search(path))


def allowed(text: str) -> frozenset[tuple[str, str]]:
    """Each (rule, value) the file's `chock:allow` object lists; none for any other shape or an unreadable file."""
    try:
        document = json_value(text)
    except UnreadableError:
        return frozenset()
    entry = document.get(KEY) if isinstance(document, dict) else None
    if not isinstance(entry, dict):
        return frozenset()
    return frozenset(
        (rule, value)  # compared as written: a waiver names one exact key
        for rule, values in entry.items()
        if isinstance(values, list)
        for value in values
        if isinstance(value, str) and value.strip()
    )
