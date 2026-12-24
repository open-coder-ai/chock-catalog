"""The two removals that are routine although they look like the dangerous ones (shared byte for byte).

A named folder under /tmp that the agent does not work in, and `find` removing only regenerable files below the
folder it starts in. Anything either reader cannot place keeps the verdict it had.
"""

import re
from pathlib import Path

from chock_shellparse import Cmd

_TEMP = ("/tmp/", "/var/tmp/")  # noqa: S108 -- the paths a command names, nothing is created here
_UNPLACED = re.compile(r"[$`*?\[\]{}\\]")
#: A command on the same line that can put a link where the removal will later walk.
_LINKERS = re.compile(r"(?<![\w.-])(ln|mv|cp|rsync|tar|unzip|git)(?![\w.-])")
#: xargs hands the removal more paths than the line shows.
_FED = re.compile(r"(?<![\w.-])xargs(?![\w.-])")
_REGENERABLE = frozenset(("*.pyc", "*.pyo", "__pycache__", ".DS_Store"))
_PLAIN = re.compile(r"-type [fd]|-(max|min)depth \d+|-print")


def _working_tree() -> Path:
    """The repository around the folder the agent works in, else that folder."""
    here = Path.cwd().resolve()
    return next((p for p in (here, *here.parents) if (p / ".git").exists()), here)


def scratch(path: str, raw: str) -> bool:
    """`/tmp/<name>` or deeper, spelled out, outside and not around the working tree, with no link leading out."""
    base = next((t for t in _TEMP if path.startswith(t)), None)
    if base is None or _UNPLACED.search(path) or _FED.search(raw):
        return False
    parts = path[len(base) :].removesuffix("/").split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    slashed = path.endswith("/")
    if (len(parts) > 1 or slashed) and _LINKERS.search(raw):
        return False
    named = Path(path)
    # Without a slash the last part is only unlinked when it is itself a link, so only its parent is followed.
    real = named.resolve() if slashed or not named.is_symlink() else named.parent.resolve() / named.name
    roots = [Path(t).resolve() for t in _TEMP]
    work = _working_tree()
    return any(r in real.parents for r in roots) and not (real == work or work in real.parents or real in work.parents)


def relaxed(cmd: Cmd, raw: str) -> Cmd:
    """The command as the file rows judge it: an rm without its scratch folders (a `.git` stays), a safe find bare."""
    if cmd.name == "rm":
        return cmd._replace(args=[a for a in cmd.args if Path(a).name == ".git" or not scratch(a, raw)])
    return cmd._replace(args=[]) if cmd.name == "find" and regenerable_find(cmd.args) else cmd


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
