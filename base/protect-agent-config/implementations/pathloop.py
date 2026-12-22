"""A line that is nothing but plain `for` loops, rewritten by its text alone as the commands it stands for (stdlib only).

`for NAME in WORDS; do BODY; done`, where BODY is plain commands that use the variable only as a whole quoted word.
`for f in *.log; do rm "$f"; done` is judged as `rm *.log` is. No disk, no git: any other line is judged as written.
"""

from __future__ import annotations

import re

_LOOP = re.compile(
    r"for (?P<name>[a-z]\w*) +in +(?P<words>[^;\n]+?) *[;\n]\s*do\s+(?P<body>.*?)[;\n]\s*done", re.DOTALL
)
_BETWEEN = re.compile(r"\s*[;\n]\s*")
_ITEM = re.compile(r"[\w./*?+][\w./*?+-]*")  # no space, quote, `$`, `~`, brace, bracket or leading dash
_WORD = re.compile(r"[\w./=:+,@%-]+")
# Commands that run no script text and set no variable; any other command in a body leaves the loop as it is.
_PLAIN = frozenset(
    (
        *("rm", "mv", "cp", "git", "cat", "echo", "head", "tail", "wc", "grep", "ls", "stat", "file", "du", "test"),
        *("touch", "chmod", "gzip", "gunzip", "md5sum", "sha256sum", "basename", "dirname"),
    )
)
_LOOPS, _WORDS, _COMMANDS = 8, 32, 64
_GLOBS, _LEVELS = 8, 3  # glob words on a line, and wildcard folders in one: the guard follows each on disk


def _plain_words(words: list[str]) -> bool:
    globs = [w for w in words if "*" in w or "?" in w]
    return (
        len(words) <= _WORDS
        and all(_ITEM.fullmatch(w) for w in words)
        and len(globs) <= _GLOBS
        and all(sum("*" in p or "?" in p for p in w.split("/")) <= _LEVELS for w in globs)
    )


def _body(text: str, name: str, words: list[str]) -> list[str] | None:
    """Each command of a loop body once per word, or None when the body is more than plain commands."""
    held = {f'"${name}"', f'"${{{name}}}"'}
    statements = [s for part in re.split(r"[;\n]", text) if (s := part.split())]
    plain = all(s[0] in _PLAIN and all(a in held or _WORD.fullmatch(a) for a in s[1:]) for s in statements)
    if not statements or not plain or len(statements) * len(words) > _COMMANDS:
        return None
    return [" ".join(word if a in held else a for a in s) for word in words for s in statements]


def unrolled(line: str) -> str | None:
    """The commands a line of loops runs, one per line; None when any part of the line is something else."""
    text, at, commands = line.strip(), 0, []
    for _ in range(_LOOPS):
        match = _LOOP.match(text, at)
        if match is None or not _plain_words(words := match["words"].split()):
            return None
        if (body := _body(match["body"], match["name"], words)) is None:
            return None
        commands += body
        at = match.end()
        if at == len(text):
            return "\n".join(commands) if len(commands) <= _COMMANDS else None
        if (between := _BETWEEN.match(text, at)) is None:
            return None
        at = between.end()
    return None
