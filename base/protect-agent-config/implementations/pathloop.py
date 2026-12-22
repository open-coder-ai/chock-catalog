"""The names a loop variable can hold, when the line shows them: a literal `for` list or a git listing (stdlib only)."""

from __future__ import annotations

import itertools
import os
import posixpath
import re
from typing import Any

from chock_shellparse.parse import Cmd, _Clause
from pathtext import SUBST

_LISTING = {
    "ls-files": frozenset(("-z", "-m", "--modified", "-c", "--cached", "-d", "--deleted", "-o", "--others")),
    "diff": frozenset(("-z", "--name-only", "--cached", "--staged")),
}
_EXTRA = ("--exclude-standard", "--diff-filter=")
_UNCLEAR = re.compile(r"[$`*?\[:]")
_NAME = re.compile(r"[A-Za-z_]\w*")
_DEFINES = re.compile(r"[\w-]\s*\(\s*\)|(?:^|[;&|\n])\s*function\s")  # `f() {` and `function f`
_VALUES = 64  # the most names, or combinations of names, one loop body is read with
_ENTRIES = 20000  # the most files a listed folder is looked through before the loop is left unread
_ONE = "chock-listed"  # a plain name standing for any file a clean folder lists


def _clean(w: Any, path: str, env: dict[str, str]) -> bool:
    """Whether a folder exists, and neither it nor anything on disk below it is, or links to, a protected path."""
    if _UNCLEAR.search(path) or w.reaches(path, env, parents=True, whole=True):
        return False
    inside, loose = w._path(path, env)
    top = os.path.join(w.base, path if w.cwd == "." else posixpath.join(w.cwd or "", path))
    if loose or not os.path.isdir(top):
        return False
    seen = 0
    for folder, dirs, files in os.walk(top):
        for entry in (*dirs, *files):
            seen += 1
            here = os.path.join(folder, entry)
            relative = posixpath.join(inside, os.path.relpath(here, top).replace(os.sep, "/"))
            if seen > _ENTRIES or w.hit(w.normal(relative)):
                return False
            if os.path.islink(here) and _escapes(w, here):
                return False
    return True


def _escapes(w: Any, link: str) -> bool:
    """Whether a link ends at a protected path, a folder holding one, the repository folder or outside it."""
    there = os.path.relpath(os.path.realpath(link), os.path.realpath(w.base)).replace(os.sep, "/")
    path = w.normal(there)
    return path in (".", "..") or path.startswith("../") or w.hit(path) or w._parent(path)


def _listed(w: Any, cmd: Cmd) -> list[str] | None:
    """A name for each folder `git ls-files` or `git diff --name-only -- DIRS` is limited to, when all are clean."""
    if cmd.name != "git" or cmd.env.keys() - {"PWD"} or cmd.writes or not cmd.args or cmd.args[0] not in _LISTING:
        return None
    sub, rest = cmd.args[0], cmd.args[1:]
    before = rest[: rest.index("--")] if "--" in rest else rest
    options = [a for a in before if a.startswith("-")]
    if any(a not in _LISTING[sub] and not a.startswith(_EXTRA) for a in options):
        return None
    if sub == "diff" and ("--name-only" not in options or "--" not in rest or w.cwd != "."):
        return None
    paths = rest[rest.index("--") + 1 :] if "--" in rest else []
    paths = [*(a for a in before if sub == "ls-files" and not a.startswith("-")), *paths]
    if not paths or not all(_clean(w, p, cmd.env) for p in paths):
        return None
    return [posixpath.join(p, _ONE) for p in paths]


class Loops:
    """The loops the walk is inside, and what each one's variable holds."""

    def __init__(self, line: list[tuple[_Clause, str]]) -> None:
        self.stack: list[tuple[str, list[str]] | None] = []
        self.fed_done = any(c.words[:1] == ["done"] and c.reads for c, _ in line)
        self.calls = any(c.words[:1] == ["function"] or _DEFINES.search(" ".join(c.words)) for c, _ in line)
        heads = [w for c, _ in line if (w := _head(c.words))]
        self.heads = {name: heads.count(name) for name in heads}

    def bound(self, w: Any, name: str) -> bool:
        """Whether the variable is set by nothing but the loop heads that name it."""
        bindings = w.bound
        return (
            not (bindings.opaque or self.calls or _DEFINES.search(w.text))  # a function can set it from elsewhere
            and name not in bindings.refs
            and bindings.counts[name] == 2 * self.heads.get(name, 0) > 0
        )

    def enter(self, w: Any, clause: _Clause, cmds: list[Cmd], before: list[Cmd]) -> None:
        """Push at a loop head, pop at `done`."""
        words = list(clause.words)
        while words[:1] and words[0] in ("do", "then", "else", "!", "{"):
            words.pop(0)
        if words[:1] == ["done"]:
            self.stack = self.stack[:-1]
            return
        if inner := _head(clause.words):  # an inner loop of the same name leaves the outer one's value unknown
            self.stack = [None if held and held[0] == inner else held for held in self.stack]
        if words[:1] in (["for"], ["select"]):
            name, listed = words[1] if len(words) > 1 else "", words[3:] if words[2:3] == ["in"] else []
            literal = listed and not any("$" in v or "`" in v or SUBST in v for v in listed)
            self.stack.append((name, listed) if literal and self.bound(w, name) else None)
        elif words[:1] in (["while"], ["until"]):
            name, found = _head(clause.words), None
            if name and not self.fed_done and len(before) == 1 and not (cmds and cmds[0].reads):
                found = _listed(w, before[0])
            self.stack.append((name, found) if found and self.bound(w, name) else None)

    def each(self, cmd: Cmd) -> list[Cmd]:
        """The command once for every combination of the names its loop variables can hold."""
        held = {name: found for name, found in filter(None, self.stack)}
        used = [n for n in held if any(_uses(n, a) for a in (*cmd.args, *cmd.writes, *cmd.env.values()))]
        sizes = 1
        for name in used:
            sizes *= len(held[name])
        if not used or sizes > _VALUES:
            return [cmd]
        found = []
        for chosen in itertools.product(*(held[n] for n in used)):
            values = dict(zip(used, chosen, strict=True))
            found.append(
                cmd._replace(
                    args=[_put(a, values) for a in cmd.args],
                    writes=[_put(a, values) for a in cmd.writes],
                    env={k: _put(v, values) for k, v in cmd.env.items()},
                )
            )
        return found


def _head(words: list[str]) -> str:
    """The variable a `for NAME in …` or `while [IFS=] read [-r] NAME` head sets, else empty."""
    words = [w for w in words if w not in ("do", "then", "else", "!", "{") and w != "IFS="]
    if words[:1] in (["for"], ["select"]):
        name = (words[1:2] or [""])[0]
    elif words[:2] == ["while", "read"]:
        rest = [w for w in words[2:] if w != "-r"]
        name = rest[0] if len(rest) == 1 else ""
    else:
        return ""
    return name if _NAME.fullmatch(name) else ""


def _uses(name: str, text: str) -> bool:
    return re.search(rf"\$(?:\{{{name}\}}|{name}(?!\w))", text) is not None


def _put(text: str, values: dict[str, str]) -> str:
    for name, value in values.items():
        text = re.sub(rf"\$(?:\{{{name}\}}|{name}(?!\w))", lambda _, v=value: v, text)
    return text
