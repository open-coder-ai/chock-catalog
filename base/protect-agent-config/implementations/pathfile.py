"""What a patch, a names file, an archive or a ref named on the line would write: read, never run (stdlib only)."""

from __future__ import annotations

import glob
import os
import posixpath
import re
import subprocess
import tarfile
import time
import zipfile
from fnmatch import fnmatchcase
from typing import Any

from chock_shellparse import abbreviates, flags_of
from pathmatch import expand, values

# What is read is bounded; past a bound the line is refused.
MEMBERS = 20_000
_BYTES = 8_000_000
_PACKED = 200_000_000
_SECONDS = 3.0
_PATCHED = re.compile(r"^(?:\+\+\+ |--- |rename (?:to|from) |copy to |diff --git a/\S+ )(?:[ab]/)?(\S+)", re.MULTILINE)
REPORTS = frozenset(("--check", "--stat", "--numstat", "--summary"))
_FLOOR = 3  # `--` and one letter


def option_values(args: list[str], short: str, longs: tuple[str, ...]) -> list[str]:
    """The values given to a short option (`-x CMD`, `-xCMD`, `-ix CMD`) and to long options by any prefix (`--exec=CMD`, `--exec CMD`)."""
    found, at = [], 0
    while at < len(args):
        arg, at = args[at], at + 1
        name, equals, value = arg.partition("=")
        if arg.startswith("--"):
            if any(abbreviates(name, full, _FLOOR) for full in longs):
                found.append(value if equals else (args[at : at + 1] or [""])[0])
                at += not equals
        elif short and arg.startswith("-") and short in arg[1:]:
            tail = arg[1:].partition(short)[2]
            found.append(tail or (args[at : at + 1] or [""])[0])
            at += not tail
    return found


def real(base: str, path: str) -> str | None:
    """`path` below `base` as the disk spells it (the guard holds paths lowercased), or None."""
    here = "/" if path.startswith("/") else base
    for part in path.split("/"):
        if part in ("", "."):
            continue
        try:
            names = os.listdir(here)
        except OSError:
            return None
        found = part if part in names or part == ".." else next((n for n in names if n.lower() == part.lower()), None)
        if found is None:
            return None
        here = os.path.join(here, found)
    return here


def _folder(w: Any) -> str | None:
    """The folder the command runs in, `git -C` included; None when the line does not show it."""
    here = None if w.cwd is None else real(w.base, w.cwd)
    return None if here is None else os.path.join(here, *w.chdirs)


def files(w: Any, token: str, env: dict[str, str]) -> list[str]:
    """The files on disk a word names, a glob expanded."""
    word, folder = os.path.expanduser(expand(token, env)), _folder(w)
    if not word or "$" in word or folder is None:
        return []
    path = os.path.join(folder, word)
    return [p for p in ([path] if os.path.isfile(path) else sorted(glob.glob(path))) if os.path.isfile(p)]


def contents(w: Any, token: str, env: dict[str, str]) -> list[str] | None:
    """The text of each file a word names; None when there is too much of it to read."""
    found = []
    for path in files(w, token, env):
        try:
            with open(path, "rb") as handle:
                data = handle.read(_BYTES + 1)
        except OSError:
            continue  # the command cannot read it either; a fault here would leave the rest of the line unjudged
        if len(data) > _BYTES:
            return None
        found.append(data.decode("utf-8", "replace"))
    return found


def patch_names(text: str) -> list[str]:
    return [p for p in _PATCHED.findall(text) if p != "/dev/null"]


def lands(w: Any, prefix: str, names: list[str]) -> bool:
    """Whether one of `names`, written below `prefix`, is protected."""
    return any(w.hit(w.normal(posixpath.normpath(posixpath.join(prefix, n)))) for n in names)


def patched(w: Any, tokens: list[str], env: dict[str, str], prefix: str = "") -> bool:
    """Whether a patch file named by one of `tokens` changes a protected path."""
    for token in tokens:
        texts = contents(w, token, env)
        if texts is None or any(lands(w, prefix, patch_names(text)) for text in texts):
            return True
    return False


def apply(w: Any, args: list[str], env: dict[str, str]) -> bool:
    """`git apply` and `git am`: the files the patch names, and where `--include` and `--directory` put them."""
    named = option_values(args, "", ("--include", "--directory"))
    if any(w.reaches(t, env, parents=True) for t in named):
        return True
    if (REPORTS & set(args) and "--apply" not in args) or ("--cached" in args and "--index" not in args):
        return False
    return patched(w, [*(a for a in args if not a.startswith("-")), *w.reads], env)


def patch(w: Any, args: list[str], env: dict[str, str]) -> bool:
    """`patch` given no file of its own: the files the patch names, below `-d DIR` or the working folder.

    A file, `-o` or `-d` on the line is judged as every `patch` argument is.
    """
    given = option_values(args, "i", ("--input",))
    moved = option_values(args, "d", ("--directory",))
    taken = {*given, *moved, *option_values(args, "o", ("--output",))}
    if "--dry-run" in args or any(not a.startswith("-") and a not in taken for a in values(args)):
        return False
    return patched(w, [*given, *w.reads], env, w._path(moved[-1] if moved else ".", env)[0])


def tree(w: Any, *argv: str) -> bool:
    """Whether a read-only git listing names a protected path; one that takes too long counts, one that fails does not."""
    folder = _folder(w)
    if folder is None:
        return False
    try:
        done = subprocess.run(  # noqa: S603 -- git itself, listing names; refs and paths are arguments, no filter or monitor runs
            ["git", "-C", folder, "-c", "core.fsmonitor=false", *argv],  # noqa: S607
            capture_output=True,
            timeout=_SECONDS,
            check=False,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1"},
        )
    except subprocess.TimeoutExpired:
        return True
    except OSError:
        return False
    names = done.stdout.decode("utf-8", "replace").split("\0") if done.returncode == 0 else []
    return lands(w, "", [n for n in names if n])


def differs(w: Any, ref: str, paths: list[str]) -> bool:
    """Whether writing `paths` as `ref` has them changes a protected file the index holds another way."""
    if ref.startswith("-") or not paths:
        return False
    return tree(w, "diff", "--cached", "--name-only", "--no-renames", "--no-relative", "-z", ref, "--", *paths)


def restored(w: Any, sub: str, args: list[str]) -> bool:
    """`git checkout REF [--] PATHS` and `git restore --source=REF PATHS`."""
    dash = args.index("--") if "--" in args else len(args)
    operands = [a for a in args[:dash] if not a.startswith("-")]
    if sub == "restore":
        source = option_values(args[:dash], "s", ("--source",))
        if not source or ("-S" in flags_of(args) and not flags_of(args) & {"-W", "--worktree"}):
            return False
        if source[-1] in operands:
            operands.remove(source[-1])
        return differs(w, source[-1], args[dash + 1 :] or operands)
    if flags_of(args[:dash]) & {"-b", "-B", "--orphan"} or not operands:
        return False
    return differs(w, operands[0], args[dash + 1 :] if dash < len(args) else operands[1:])


def read_tree(w: Any, args: list[str], env: dict[str, str]) -> bool:
    """`git read-tree -u` writes the last tree it is given into the worktree, below `--prefix` when there is one."""
    flags = flags_of(args)
    trees = [a for a in args if not a.startswith("-")]
    if "-u" not in flags or flags & {"-n", "--dry-run"} or not trees:
        return False
    if prefixes := option_values(args, "", ("--prefix",)):
        return any(w.reaches(p, env, parents=True) for p in prefixes)
    return differs(w, trees[-1], [":/"])


def members(path: str) -> list[str] | None:
    """The names an archive holds (none for a file that is no archive); None when it is too long to list."""
    names: list[str] = []
    deadline = time.monotonic() + _SECONDS
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as packed:
                names = packed.namelist()
            return None if len(names) > MEMBERS else names
        with tarfile.open(path) as held:
            if os.path.getsize(path) > _PACKED:
                return None
            for info in held:
                names.append(info.name)
                if len(names) > MEMBERS or time.monotonic() > deadline:
                    return None
    except Exception:  # noqa: BLE001 -- a damaged or foreign file: what was listed before the fault is judged
        return names
    return names


def unpacks(w: Any, words: list[str], env: dict[str, str], dest: str, wanted: list[str]) -> bool:
    """Whether extracting an archive among `words` into `dest` (only `wanted` members, if any) writes a protected path."""
    prefix = w._path(dest, env)[0]
    for word in words:
        for path in files(w, word, env) or files(w, f"{word}.zip", env):
            names = members(path)
            if names is None:
                return True
            if wanted:
                names = [n for n in names if any(fnmatchcase(n, m) or n.startswith(f"{m.rstrip('/')}/") for m in wanted)]
            if lands(w, prefix, names):
                return True
    return False


def module_extract(w: Any, args: list[str], env: dict[str, str]) -> bool:
    """`python -m zipfile -e ARCHIVE DIR` and `python -m tarfile -e ARCHIVE [DIR]`."""
    if "-m" not in args:
        return False
    module, rest = (args[args.index("-m") + 1 : args.index("-m") + 2] or [""])[0], args[args.index("-m") + 2 :]
    if module not in ("zipfile", "tarfile") or rest[:1] not in (["-e"], ["--extract"]):
        return False
    dest = (rest[2:3] or ["."])[0]
    if w.outside(dest, env) and not w.reaches(dest, env, parents=True, whole=True):
        return False
    return unpacks(w, rest[1:2], env, dest, [])
