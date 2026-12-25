"""Where bash expands a command inside quoted text or a here-document (stdlib only; shared byte for byte by the guards)."""

import re
from collections.abc import Callable

# A word up to its next double quote: plain text, an escaped character, a single-quoted string.
_PLAIN = re.compile(r"""(?:[^\s;&|()<>'"\\`]|\\.|'[^']*')+""", re.DOTALL)
_STOPS = re.compile(r"""\\.|\$\(|`|\"""", re.DOTALL)
_BACKTICKS = re.compile(r"`((?:[^`\\]|\\.)*)`", re.DOTALL)
_UNESCAPE = {'"': re.compile(r'\\([$`\\"])'), "": re.compile(r"\\([$`\\])")}

# The index past the `)` closing the substitution whose text starts at the given index, or None.
Closing = Callable[[str, int], "int | None"]


def _arithmetic(script: str) -> bool:
    """`$((...))`: the `(` that opens the script closes at its very end."""
    if script[:1] != "(":
        return False
    depth = 0
    for at, char in enumerate(script):
        depth += (char == "(") - (char == ")")
        if not depth:
            return at == len(script) - 1
    return False


def expansions(text: str, at: int, stop: str, closing: Closing) -> tuple[int, list[str]] | None:
    """(index past `stop`, the scripts bash runs up to there), reading quoted text (`stop` is `"`) or a here-document (`stop` is empty).

    None when a substitution or the quoted text never ends.
    """
    found: list[str] = []
    summed = 0  # up to here the text is arithmetic already measured
    while match := _STOPS.search(text, at):
        mark, at = match.group(), match.end()
        if mark == stop:
            return at, found
        if mark == "`":
            body = _BACKTICKS.match(text, match.start())
            if body is None:
                return None
            found.append(_UNESCAPE[stop].sub(r"\1", body[1]))
            at = body.end()
        elif mark == "$(" and not (match.start() < summed and text[at : at + 1] == "("):
            past = closing(text, at)
            if past is None:
                return None
            script = text[at : past - 1]
            if _arithmetic(script):
                summed = past  # not a command, but a substitution inside it is
            else:
                found.append(script)
                at = past
    return None if stop else (len(text), found)


def read_word(text: str, at: int, closing: Closing) -> tuple[int, list[str]] | None:
    """(index past the shell word starting at `at`, the scripts in its double quotes), or None when no word can be read."""
    start, found = at, []
    while at < len(text):
        if plain := _PLAIN.match(text, at):
            at = plain.end()
        elif text[at] == '"':
            quoted = expansions(text, at + 1, '"', closing)
            if quoted is None:
                return None
            at, found = quoted[0], found + quoted[1]
        else:
            break
    return (at, found) if at > start else None
