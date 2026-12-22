"""A line that is nothing but plain `for` loops, rewritten by its text alone as the commands it stands for (stdlib only).

`for NAME in WORDS; do BODY; done`, where BODY is plain commands that use the variable only as a whole quoted word.
`for f in *.log; do rm "$f"; done` is judged as `rm *.log` is. No disk, no git: any other line is judged as written.
The line is split at `;` and newlines and read once, and it and what it stands for are short: a hook that runs out of
time lets the command through.
"""

from __future__ import annotations

import re

_READABLE = re.compile(r"[\t\n -~]*")  # no other character: Python and the shell must split the same words
_NOT_SHELL = re.compile(r"^\s*;|;[ \t\n]*;|\bdo[ \t]*;")  # an empty command: the shell refuses the line
_SEPARATOR = re.compile(r"[;\n]")
_NAME = re.compile(r"[a-z]\w*")
_ITEM = re.compile(r"[\w./*?+][\w./*?+-]*")  # no space, quote, `$`, `~`, brace, bracket or leading dash
_WORD = re.compile(r"[\w./=:+,@%-]+")
# Commands that run no script text and set no variable; any other command in a body leaves the loop as it is.
_PLAIN = frozenset(
    (
        *("rm", "mv", "cp", "git", "cat", "echo", "head", "tail", "wc", "grep", "ls", "stat", "file", "du", "test"),
        *("touch", "chmod", "gzip", "gunzip", "md5sum", "sha256sum", "basename", "dirname"),
    )
)
_LINE, _UNROLLED, _STATEMENT = 2000, 4000, 500  # characters: the line, what it stands for, one command of a body
_LOOPS, _WORDS, _COMMANDS = 8, 32, 64
_GLOBS, _LEVELS = 8, 3  # glob words on a line, and wildcard folders in one: the guard follows each on disk


def _plain_words(words: list[str]) -> bool:
    globs = [w for w in words if "*" in w or "?" in w]
    return (
        0 < len(words) <= _WORDS
        and all(_ITEM.fullmatch(w) for w in words)
        and len(globs) <= _GLOBS
        and all(sum("*" in p or "?" in p for p in w.split("/")) <= _LEVELS for w in globs)
    )


def _body(statements: list[list[str]], name: str, words: list[str]) -> list[str] | None:
    """Each command of a loop body once per word, or None when the body is more than plain commands."""
    held = {f'"${name}"', f'"${{{name}}}"'}
    plain = all(
        s[0] in _PLAIN and len(" ".join(s)) <= _STATEMENT and all(a in held or _WORD.fullmatch(a) for a in s[1:])
        for s in statements
    )
    if not statements or not plain or len(statements) * len(words) > _COMMANDS:
        return None
    return [" ".join(word if a in held else a for a in s) for word in words for s in statements]


def _loop(parts: list[list[str]]) -> tuple[list[str], int] | None:
    """The commands of the loop the parts begin with, and how many parts it takes."""
    head = parts[0]
    if head[:1] != ["for"] or head[2:3] != ["in"] or not _NAME.fullmatch(head[1]) or not _plain_words(head[3:]):
        return None
    if ["done"] not in parts or parts[1][:1] != ["do"]:
        return None
    end = parts.index(["done"])
    statements = [s for s in (parts[1][1:], *parts[2:end]) if s]
    body = _body(statements, head[1], head[3:])
    return None if body is None else (body, end + 1)


def unrolled(line: str) -> str | None:
    """The commands a line of loops runs, one per line; None when any part of the line is something else."""
    if len(line) > _LINE or not _READABLE.fullmatch(line) or _NOT_SHELL.search(line):
        return None
    parts = [words for part in _SEPARATOR.split(line) if (words := part.split())]
    commands: list[str] = []
    for _ in range(_LOOPS):
        if not parts or (found := _loop(parts)) is None:
            return None
        commands += found[0]
        parts = parts[found[1] :]
        if not parts:
            text = "\n".join(commands)
            return text if len(commands) <= _COMMANDS and len(text) <= _UNROLLED else None
    return None
