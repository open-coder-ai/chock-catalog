"""A line that is nothing but loops of two exact shapes, rewritten as the commands they run (stdlib only).

`for NAME in PLAIN ...; do BODY; done` and `git ls-files [--] FOLDERS | while read NAME; do BODY; done`, where BODY is
plain commands that use the variable only as a whole quoted word. Any other line is left as it is, and judged as it is.
"""

from __future__ import annotations

import glob
import os
import posixpath
import re
import subprocess
from typing import Any

from pathset import hit

_TAIL = r" *[;\n]\s*do\s+(?P<body>.*?)[;\n]\s*done"
_FOR = re.compile(r"for (?P<name>[a-z_]\w*) +in +(?P<items>[^;\n]+?)" + _TAIL, re.DOTALL)
_READ = re.compile(
    r"git ls-files(?: +--)?(?P<items>(?: +[\w./+-]+)+) *\| *while +(?:IFS= +)?read +(?:-r +)?(?P<name>[a-z_]\w*)"
    + _TAIL,
    re.DOTALL,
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
_LOOPS, _VALUES, _COMMANDS = 8, 32, 64
_ENTRIES = 5000  # the most files and folders looked through for one line
_ONE = "chock-listed"  # a plain name standing for any file a clean folder lists


class _Budget(dict[str, bool]):
    """Each folder's answer, and how many entries may still be looked through."""

    left = _ENTRIES


def _indexed(w: Any, folder: str) -> list[str] | None:
    """The files the index holds below a folder; None when git cannot say, or one of them is a link."""
    command = ["git", "-c", "core.fsmonitor=false", "ls-files", "-s", "-z", "--", folder]
    here = os.path.join(w.base, "" if w.cwd == "." else w.cwd)
    try:
        done = subprocess.run(  # noqa: S603 -- a fixed git argv; the folder follows `--`, never a shell word
            command, cwd=here, capture_output=True, text=True, timeout=5, check=True
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None
    entries = [entry.partition("\t") for entry in done.stdout.split("\0") if entry]
    return None if any(head.startswith("120000") for head, _, _ in entries) else [name for _, _, name in entries]


def _looked(w: Any, folder: str, seen: _Budget) -> bool:
    """Whether nothing below a folder, in the index or on disk, is a link or a path that blocks or asks."""
    top = os.path.join(w.base, "" if w.cwd == "." else w.cwd, folder)
    names = _indexed(w, folder) if os.path.isdir(top) and not os.path.islink(top) else None
    if names is None:
        return False
    inside = w._path(folder, {})[0]
    seen.left -= len(names)
    for here, dirs, files in os.walk(top):
        seen.left -= len(dirs) + len(files)
        if seen.left < 0 or any(os.path.islink(os.path.join(here, n)) for n in (*dirs, *files)):
            return False
        below = os.path.relpath(here, top).replace(os.sep, "/")
        names += [posixpath.join(folder, below, n) for n in (*dirs, *files)]
    # `hit` here is the path test itself: the walk's own counts only what blocks, and a path that asks is not clean
    return seen.left >= 0 and not any(
        hit(posixpath.normpath(posixpath.join(inside, posixpath.relpath(n, folder)))) for n in names
    )


def _clean(w: Any, folder: str, seen: _Budget) -> bool:
    folder = folder.rstrip("/") or "/"
    if ".." in folder.split("/") or w.reaches(folder, {}, parents=True, whole=True):
        return False
    if folder not in seen:
        seen[folder] = _looked(w, folder, seen)
    return seen[folder]


def _literal(w: Any, item: str, seen: _Budget) -> bool:
    """Whether a `for` item is a plain word, or a glob that stays in its folder and matches only unprotected files."""
    parts = item.split("/")
    if not _ITEM.fullmatch(item) or ".." in parts:
        return False
    if not any(c in item for c in "*?"):
        return True
    if any(p.startswith(".") and ("*" in p or "?" in p) for p in parts):
        return False
    here = os.path.join(w.base, "" if w.cwd == "." else w.cwd)
    for found in glob.iglob(os.path.join(glob.escape(here), item)):
        seen.left -= 1
        name = os.path.relpath(found, here).replace(os.sep, "/")
        if seen.left < 0 or os.path.islink(found) or hit(name):
            return False
        if os.path.isdir(found) and not _clean(w, name, seen):
            return False
    return True


def _values(w: Any, match: re.Match[str], seen: _Budget) -> list[str] | None:
    items = match["items"].split()
    if len(items) > _VALUES or any(i.startswith("-") for i in items):
        return None
    if match.re is _FOR:
        return items if all(_literal(w, i, seen) for i in items) else None
    return [posixpath.join(i, _ONE) for i in items] if all(_clean(w, i, seen) for i in items) else None


def _body(text: str, name: str, values: list[str]) -> list[str] | None:
    """Each command of a loop body once per value, or None when the body is more than plain commands."""
    held = {f'"${name}"', f'"${{{name}}}"'}
    statements = [words for part in re.split(r"[;\n]", text) if (words := part.split())]
    plain = all(s[0] in _PLAIN and all(a in held or _WORD.fullmatch(a) for a in s[1:]) for s in statements)
    if not statements or not plain or len(statements) * len(values) > _COMMANDS:
        return None
    return [" ".join(v if a in held else a for a in s) for v in values for s in statements]


def unrolled(w: Any, line: str) -> str | None:
    """The commands a line of loops runs, one per line; None when any part of the line is something else."""
    text, at, seen, commands = line.strip(), 0, _Budget(), []
    for _ in range(_LOOPS):
        match = _FOR.match(text, at) or _READ.match(text, at)
        if match is None or (values := _values(w, match, seen)) is None:
            return None
        if (body := _body(match["body"], match["name"], values)) is None:
            return None
        commands += body
        at = match.end()
        if at == len(text):
            return "\n".join(commands) if len(commands) <= _COMMANDS else None
        if (between := _BETWEEN.match(text, at)) is None:
            return None
        at = between.end()
    return None
