"""`chock: allow <rule>` in a comment, and which of those lines an agent's change may keep.

An agent's waived line counts only where the committed copy of the file holds the same line under the same
table, the same enclosing lines and the same here-document, and no more times than it does there.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator

from devenv.core import blank_strings
from devenv.risk import FILE_MAX, readable

#: A waiver counts only inside a comment, never inside a value such as a hook's command string.
_WAIVER = re.compile(r"(?:^[ \t]*;|(?:^|\s)(?:#|//|<!--|/\*))[ \t]*chock:[ \t]*allow[ \t]+(dev-[a-z-]+)", re.MULTILINE)
_HEREDOC = re.compile(r"(?<!<)<<(?!<)-?[ \t]*[\"']?([A-Za-z_]\w*)")


def _places(text: str) -> Iterator[tuple[int, str]]:
    """Each line with the place it stands in: the table, the here-document and the less indented lines above."""
    table, ends, opener = "", "", ""
    above: list[tuple[int, int]] = []  # (indent, a hash of that line and all above it)
    for line in text.split("\n"):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if ends:
            yield hash((table, opener)), line
            ends = "" if stripped == ends else ends
            continue
        if stripped and not stripped.startswith(("#", ";", "//")):
            while above and above[-1][0] >= indent:
                above.pop()
        place = hash((table, above[-1][1] if above else 0))
        yield place, line
        if not stripped or stripped.startswith(("#", ";", "//")):
            continue
        if stripped.startswith("[") and stripped.endswith("]") and not indent:
            table = stripped
        above.append((indent, hash((place, stripped))))
        heredoc = _HEREDOC.search(line)
        if heredoc:
            ends, opener = heredoc.group(1), stripped


def _rules(text: str) -> list[list[str]]:
    """The rules each line's comment names, strings removed so a value cannot pose as one."""
    return [_WAIVER.findall(line) for line in blank_strings(text).split("\n")]


def waived_lines(text: str, head: str | None) -> set[tuple[int, str]]:
    """The (line number, rule) pairs a comment waives. With `head` (an agent's change), only committed places."""
    if len(text) > FILE_MAX:
        return set()
    text = readable(text)
    if not _WAIVER.search(text):
        return set()
    named = _rules(text)
    if head is None:
        return {(number, rule) for number, rules in enumerate(named, 1) for rule in rules}
    committed = Counter(_places(readable(head[:FILE_MAX])))
    seen: Counter = Counter()
    kept = set()
    for number, (place, rules) in enumerate(zip(_places(text), named, strict=False), 1):
        if rules:
            seen[place] += 1
            if seen[place] <= committed[place]:
                kept |= {(number, rule) for rule in rules}
    return kept
