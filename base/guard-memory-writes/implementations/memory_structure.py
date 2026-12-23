"""The structure of a memory file (fenced blocks, repeated entries) and the row one finding becomes."""

from __future__ import annotations

import re

FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
BULLET = re.compile(r"^([-*+]|\d+[.)])\s+")


def fenced_blocks(lines: list[str]) -> tuple[set[int], list[tuple[int, int]]]:
    """(line numbers inside any fence, [(opening line, body length)] for each block)."""
    inside: set[int] = set()
    blocks: list[tuple[int, int]] = []
    opener: tuple[int, str] | None = None
    for number, line in enumerate(lines, 1):
        match = FENCE.match(line)
        if opener is None:
            if match:
                opener = (number, match.group(1))
                inside.add(number)
        elif match and match.group(1)[0] == opener[1][0] and len(match.group(1)) >= len(opener[1]):
            blocks.append((opener[0], number - opener[0] - 1))
            inside.add(number)
            opener = None
        else:
            inside.add(number)
    if opener:
        blocks.append((opener[0], len(lines) - opener[0]))
    return inside, blocks


def normalize(line: str) -> str:
    return BULLET.sub("", " ".join(line.split()))


def duplicates(lines: list[str], skip: set[int]) -> list[tuple[int, int]]:
    """(later line, first line) for each repeated entry; headings, blanks and fenced code ignored."""
    first: dict[str, int] = {}
    repeats = []
    for number, line in enumerate(lines, 1):
        key = normalize(line)
        if number in skip or key.startswith("#") or not any(c.isalnum() for c in key):
            continue
        if key in first:
            repeats.append((number, first[key]))
        else:
            first[key] = number
    return repeats


def row(reason: str, path: str, number: int, fingerprint: str, message: str) -> dict:
    """One finding; its key is the reason and a fingerprint of what was flagged, never a line number."""
    return {"key": f"{reason}|{fingerprint}", "path": path, "line": number, "message": message}
