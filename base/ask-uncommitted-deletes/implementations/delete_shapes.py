"""The shell commands that destroy a file's only copy, read as (path word, what is lost, whether a folder is searched)."""

from __future__ import annotations

import glob
import os
import re
from collections.abc import Callable, Iterable, Iterator
from functools import partial
from typing import NamedTuple

from chock_shellparse import Cmd, abbreviates, after, flags_of, git_parts, operands, positionals

# block-destructive-commands asks about `rm -rf` of a name off this list; a test pins the list to that policy's own.
SAFE_DIRS = frozenset(
    (
        *("node_modules", "dist", "build", ".next", "__pycache__", ".cache", "tmp", ".tmp", "coverage"),
        *(".nyc_output", "target", ".turbo", ".parcel-cache"),
    )
)
# The pathspecs that name the whole worktree: block-destructive-commands blocks `git checkout` and `git restore` of them.
WHOLE = frozenset(("", ".", "..", "*", ":", ":/", ":/*", ":/.", ":(top)", ":(top)*", ":(top)."))
UNKNOWN = re.compile(r"[$`]|\{\}")
BLIND = "$"  # a target the line does not show (an xargs list, a variable)
BRANCHING = frozenset(("-b", "-B", "--orphan", "-p", "--patch"))
NO_CLOBBER = frozenset(("-n", "--no-clobber"))
TARGET_FLAGS = frozenset(("-t", "--target-directory", "-S", "--suffix"))


class Target(NamedTuple):
    """`mode`: any = its only copy gone, work = its worktree edits gone, both = worktree and index edits gone."""

    word: str
    mode: str
    deep: bool


def free(args: list[str]) -> list[str]:
    """The operands: the words that are not flags, and everything after a bare `--`."""
    cut = args.index("--") if "--" in args else len(args)
    return operands(args[:cut]) + args[cut + 1 :]


def has(flags: set[str], short: str, long: str) -> bool:
    """A short flag, or any prefix of three characters or more of the long one."""
    return short in flags or any(abbreviates(f, long, len("--r")) for f in flags if f.startswith("--"))


def descend(base: str | None, dest: str) -> str | None:
    """The folder `cd dest` or `git -C dest` reaches from `base`; None when the line does not say."""
    return None if base is None or dest == "-" or UNKNOWN.search(dest) else os.path.join(base, os.path.expanduser(dest))


def rm(cmd: Cmd, _base: str | None) -> list[Target]:
    flags = flags_of(cmd.args)
    deep, words = has(flags, "-r", "--recursive") or "-R" in flags, free(cmd.args) or [BLIND]
    if deep and has(flags, "-f", "--force") and any(w.rstrip("/").rsplit("/", 1)[-1] not in SAFE_DIRS for w in words):
        return []  # block-destructive-commands asks or blocks this one already
    return [Target(w, "any", deep) for w in words]


def overwrite(cmd: Cmd, base: str | None) -> list[Target]:
    """`mv` and `cp` onto a file that exists: the last operand, or each source's name inside the `-t` folder."""
    args = cmd.args
    into = (
        after(args, "-t")
        or after(args, "--target-directory")
        or next((a[19:] for a in args if a[:19] == "--target-directory="), "")
    )
    items = positionals(args, TARGET_FLAGS)
    if flags_of(args) & NO_CLOBBER or len(items) < (1 if into else 2):
        return []
    if any(UNKNOWN.search(i) for i in [*items, into]):
        return [Target(BLIND, "any", deep=False)]
    sources, dest = (items, into) if into else (items[:-1], items[-1])
    if not into and len(sources) == 1 and not os.path.isdir(os.path.join(base or "", dest)):
        return [Target(dest, "any", deep=False)]
    return [Target(os.path.join(dest, os.path.basename(s.rstrip("/"))), "any", deep=False) for s in sources]


def whole_tree(word: str) -> bool:
    return word.rstrip("/") in WHOLE or set(word) <= set("./")


def checkout(rest: list[str], is_commit: Callable[[str], bool]) -> list[Target]:
    """`git checkout [<tree>] [--] <path>`: without `--`, the first word is a revision when git knows it."""
    if flags_of(rest) & BRANCHING:
        return []
    cut = rest.index("--") if "--" in rest else len(rest)
    head = operands(rest[:cut])
    tree = head[:1] if cut < len(rest) or (head and is_commit(head[0])) else []
    paths = rest[cut + 1 :] if cut < len(rest) else head[len(tree) :]
    paths = paths or ([BLIND] if cut < len(rest) else [])  # `xargs git checkout --` takes its paths from stdin
    return [Target(p, "both" if tree else "work", deep=True) for p in paths if not whole_tree(p)]


def restore(rest: list[str]) -> list[Target]:
    """`git restore <path>` writes the worktree; `--staged` alone only unstages, and loses nothing."""
    flags = flags_of(rest)
    staged = bool(flags & {"-S", "--staged"})
    if staged and not flags & {"-W", "--worktree"}:
        return []
    paths = positionals(rest, frozenset(("-s", "--source"))) or [BLIND]
    return [Target(p, "both" if staged else "work", deep=True) for p in paths if not whole_tree(p)]


def git_rm(rest: list[str]) -> list[Target]:
    """`git rm -f` drops a path's edits with it; without -f git refuses, and --cached keeps the file."""
    flags = flags_of(rest)
    if not has(flags, "-f", "--force") or "--cached" in flags:
        return []
    return [Target(p, "both", "-r" in flags) for p in free(rest) or [BLIND]]


def git_base(args: list[str], base: str | None) -> str | None:
    """The folder a git command runs in: `-C <dir>` moves it, once per use."""
    for at, arg in enumerate(args[:-1]):
        base = descend(base, args[at + 1]) if arg == "-C" else base
    return base


def plan(cmds: Iterable[Cmd], cwd: str, is_commit: Callable[[str, str], bool]) -> Iterator[tuple[Target, str | None]]:
    """Each target of each command with the folder its relative words resolve against; `cd` moves that folder."""
    base: str | None = cwd
    for cmd in cmds:
        if cmd.name == "cd":
            base = descend(base, cmd.args[0] if cmd.args else "~")
        elif cmd.name == "git":
            sub, _, rest = git_parts(cmd.args)
            where = git_base(cmd.args, base)
            if sub == "checkout":
                found = checkout(rest, partial(is_commit, where or cwd))
            elif sub == "restore":
                found = restore(rest)
            else:
                found = git_rm(rest) if sub == "rm" else []
            yield from ((t, where) for t in found)
        elif cmd.name in ("rm", "mv", "cp"):
            yield from ((t, base) for t in (rm if cmd.name == "rm" else overwrite)(cmd, base))


def expand(word: str, base: str | None) -> list[str] | None:
    """The paths a word names after braces, `~` and globs, as the shell would; None when the line does not show them."""
    if UNKNOWN.search(word) or (base is None and not os.path.isabs(os.path.expanduser(word))):
        return None
    brace = re.search(r"\{([^{}]*,[^{}]*)\}", word)
    if brace:
        parts = (word[: brace.start()] + alt + word[brace.end() :] for alt in brace[1].split(","))
        return [path for part in parts for path in expand(part, base) or []]
    word = os.path.expanduser(word)
    return (glob.glob(word, root_dir=base) if any(c in word for c in "*?[") else []) or [word]


def relative(path: str, base: str | None, root: str) -> str | None:
    """`path` as a path inside the repository at `root` ('' for the root itself), None when it lies outside."""
    full = os.path.normpath(os.path.join(base or "/", path))
    full = os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full))
    found = os.path.relpath(full, root)
    return None if found.split("/")[0] == ".." else ("" if found == "." else found)
