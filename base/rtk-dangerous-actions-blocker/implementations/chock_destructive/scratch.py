"""The two removals that are routine although they look like the dangerous ones (shared byte for byte).

A named folder under /tmp, removed before anything else on the line runs, and `find` removing only regenerable
files below the folder it starts in. Anything either reader cannot place keeps the verdict it had.
"""

import os
import re
from pathlib import Path

from chock_shellparse import Cmd

_TEMP = ("/tmp/", "/var/tmp/")  # noqa: S108 -- the paths a command names, nothing is created here
_UNPLACED = re.compile(r"[$`*?\[\]{}\\]")
#: The line opens with the rm (a plain `cd` or `set` apart), and nothing runs inside it.
_FIRST = re.compile(
    # No quote, backslash or comment before the rm: the first separator is then the real one.
    r"""\s*(?:(?:cd|set)(?![\w-])[^;&|<>$`()'"\\#\n]*(?:&&|;|\n)\s*)*"""
    r"""rm(?=\s)(?:[^;&|<>$`()'"\n]|'[^']*'|"[^"$`]*"|>(?:&\d)?)*(?=[;|\n]|(?<!>)&|$)"""
)
_MOST_OPERANDS = 50
_MOST_ENTRIES = 1000  # listed below all the scratch folders of one line together
_DEPTH = 4
_REGENERABLE = frozenset(("*.pyc", "*.pyo", "__pycache__", ".DS_Store"))
_PLAIN = re.compile(r"-type [fd]|-(max|min)depth \d+|-print")


def _working_tree() -> Path:
    """The repository around the folder the agent works in, else that folder."""
    here = Path.cwd().resolve()
    return next((p for p in (here, *here.parents) if (p / ".git").exists()), here)


def _repository(path: Path) -> bool:
    """A clone or worktree (`.git`), or a bare repository."""
    return (path / ".git").exists() or ((path / "HEAD").is_file() and (path / "objects").is_dir())


def _near_repository(real: Path, temp: Path, left: list[int]) -> bool:
    """A repository at the target, above it below the temp folder, or a few levels down; a spent budget counts."""
    try:
        if any(_repository(p) for p in (real, *real.parents) if temp in p.parents):
            return True
        level = [real] if real.is_dir() and not real.is_symlink() else []
        for _ in range(_DEPTH):
            below: list[Path] = []
            for folder in level:
                with os.scandir(folder) as entries:
                    for entry in entries:
                        left[0] -= 1
                        if left[0] < 0:
                            return True
                        if entry.is_dir(follow_symlinks=False):
                            if _repository(Path(entry.path)):
                                return True
                            below.append(Path(entry.path))
            level = below
    except OSError:
        return True
    return False


def scratch(path: str, left: list[int]) -> bool:
    """`/tmp/<name>` or deeper, spelled out, clear of the working tree, HOME and any repository."""
    base = next((t for t in _TEMP if path.startswith(t)), None)
    if base is None or _UNPLACED.search(path):
        return False
    if any(p in ("", ".", "..") for p in path[len(base) :].removesuffix("/").split("/")):
        return False
    named = Path(path)
    # Without a slash the last part is only unlinked when it is itself a link, so only its parent is followed.
    real = named.resolve() if path.endswith("/") or not named.is_symlink() else named.parent.resolve() / named.name
    temp = next((r for r in (Path(t).resolve() for t in _TEMP) if r in real.parents), None)
    kept = (_working_tree(), Path.home().resolve())
    if temp is None or any(real == k or k in real.parents or real in k.parents for k in kept):
        return False
    return not _near_repository(real, temp, left)


def relaxed(cmd: Cmd, raw: str, *, first: bool) -> Cmd:
    """The command as the file rows judge it: a leading rm without its scratch folders, a safe find bare."""
    if cmd.name == "find" and regenerable_find(cmd.args):
        return cmd._replace(args=[])
    operands = [a for a in cmd.args if not a.startswith("-")]
    if cmd.name != "rm" or not first or len(operands) > _MOST_OPERANDS or not _FIRST.match(raw):
        return cmd
    left = [_MOST_ENTRIES]
    return cmd._replace(args=[a for a in cmd.args if Path(a).name == ".git" or not scratch(a, left)])


def regenerable_find(args: list[str]) -> bool:
    """`find . -name '*.pyc' -delete` and its kin: relative starts, one safe -name before the only action."""
    at = 0
    while at < len(args) and (args[at] == "." or args[at].startswith("./")) and ".." not in args[at].split("/"):
        at += 1
    if not at and not (args and args[0].startswith("-name")):
        return False
    named = acted = False
    while at < len(args):
        word, value = args[at], args[at + 1] if at + 1 < len(args) else ""
        if word == "-name" and value in _REGENERABLE:
            named, at = True, at + 2
        elif _PLAIN.fullmatch(word):
            at += 1
        elif _PLAIN.fullmatch(f"{word} {value}"):
            at += 2
        elif word == "-delete" and named:
            acted, at = True, at + 1
        elif word == "-exec" and value == "rm" and named:
            end = next((i for i in range(at + 2, len(args)) if args[i] in (";", "+")), 0)
            tail = args[at + 2 : end]
            if not end or tail[-1:] != ["{}"] or any(f not in ("-f", "-r", "-rf", "-fr") for f in tail[:-1]):
                return False
            acted, at = True, end + 1
        else:
            return False
    return acted
