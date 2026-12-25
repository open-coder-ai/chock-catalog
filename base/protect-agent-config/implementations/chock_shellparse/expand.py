"""Where bash expands a command inside quoted text or a here-document (stdlib only; shared byte for byte by the guards)."""

import re
from collections.abc import Callable
from itertools import accumulate

# A word up to its next double quote: a `${...}` of one piece, plain text, an escaped or a single-quoted one.
_PLAIN = re.compile(r"""(?:\$\{[^\s{}'"`$;&|<>\\]*\}|[^\s;&|()<>'"\\`]|\\.|'[^']*')+""", re.DOTALL)
_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"', re.DOTALL)  # a double-quoted string that holds no substitution
_STOPS = re.compile(r"""\\.|\$\(|`|\"""", re.DOTALL)
_BACKTICKS = re.compile(r"`((?:[^`\\]|\\.)*)`", re.DOTALL)
_UNESCAPE = {'"': re.compile(r'\\([$`\\"])'), "": re.compile(r"\\([$`\\])")}

# The index past the `)` closing the substitution whose text starts at the given index, or None.
Closing = Callable[[str, int], "int | None"]


class Crude(str):
    """The content of a quoted string whose substitutions could not be read: to be split crudely."""


def is_text_end(word: str) -> bool:
    """Whether a here-document with this end word, as written, is text: any quote or backslash in it."""
    return not set(word).isdisjoint("'\"\\")


def backticked(text: str, at: int) -> tuple[int, list[str]]:
    """(index past the backtick command opening at `at`, its script if unescaping changes it; else the split reads it)."""
    body = _BACKTICKS.match(text, at)
    if body is None:
        return at + 1, []
    script = _UNESCAPE[""].sub(r"\1", body[1])
    return body.end(), [script] if script != body[1] else []


def _arithmetic(script: str) -> bool:
    """`$((...))`: the `(` that opens the script closes at its very end."""
    depths = accumulate((char == "(") - (char == ")") for char in script)
    return script[:1] == "(" and next((at for at, depth in enumerate(depths) if not depth), -1) == len(script) - 1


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
    """(index past the shell word starting at `at`, the scripts in its double quotes), or None when no word can be read.

    A word with a substitution that does not close is read as written: each string ends at its next quote.
    """
    return _word(text, at, closing) or _word(text, at, None)


def _word(text: str, at: int, closing: Closing | None) -> tuple[int, list[str]] | None:
    start, found = at, []
    while at < len(text):
        if plain := _PLAIN.match(text, at):
            at = plain.end()
        elif text[at] == '"' and closing:
            quoted = expansions(text, at + 1, '"', closing)
            if quoted is None:
                return None
            at, found = quoted[0], found + quoted[1]
        elif string := _STRING.match(text, at):
            at = string.end()
            found += [Crude(string[1])] if "$(" in string[1] or "`" in string[1] else []
        else:
            break
    return (at, found) if at > start else None
