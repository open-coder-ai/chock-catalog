"""What a patch, a names file, an archive or a ref named on the line would write: read, never run (stdlib only)."""

from __future__ import annotations

import glob
import os
import posixpath
import re
import subprocess
import tarfile
import zipfile
from fnmatch import fnmatchcase
from typing import Any, NamedTuple

from chock_shellparse import abbreviates, flags_of
from pathbudget import Timed, late, left, shut, take
from pathmatch import expand, values

_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
_MOVED = ("rename from ", "rename to ", "copy from ", "copy to ")
_PATCH_VALUED = "iopdFBrVzgYD"  # `patch` letters whose value may be the next word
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
    """The plain files on disk a word names, a glob expanded; none once nothing more may be read."""
    if shut():
        return []
    word, folder = os.path.expanduser(expand(token, env)), _folder(w)
    if not word or "$" in word or folder is None:
        return []
    path = os.path.join(folder, word)
    return [p for p in ([path] if os.path.isfile(path) else sorted(glob.glob(path))) if os.path.isfile(p)]


def contents(w: Any, token: str, env: dict[str, str]) -> list[str]:
    """The text of each file a word names that the budget covers."""
    found = []
    for path in files(w, token, env):
        if not take("text", path):
            continue
        try:
            with open(path, "rb") as handle:
                found.append(handle.read().decode("utf-8", "replace"))
        except OSError:
            continue  # the command cannot read it either; a fault here would leave the rest of the line unjudged
    return found


def patch_names(text: str, strip: int | None = None) -> list[str]:
    """The files a patch's header lines name, `strip` folders off each (by default an `a/` or `b/`)."""
    names, old, new, header, lines = [], 0, 0, False, [*text.splitlines(), ""]
    for at, line in enumerate(lines[:-1]):
        if (old > 0 or new > 0) and line[:1] in ("", " ", "-", "+", "\\"):  # a hunk's own line, never a header
            old, new = old - (line[:1] in ("", " ", "-")), new - (line[:1] in ("", " ", "+"))
            continue
        old = new = 0
        if hunk := _HUNK.match(line):
            old, new, header = int(hunk[1] or 1), int(hunk[2] or 1), False
        elif line.startswith("diff --git "):
            names, header = [*names, *line.split()[2:4]], True
        elif header and line.startswith(_MOVED):
            names.append(line.split(" ", 2)[2])
        elif line.startswith(("--- ", "*** ")) and lines[at + 1].startswith("+++ " if line[0] == "-" else "--- "):
            names += [line[4:], lines[at + 1][4:]]
    found = [n.split()[0].strip('"') for n in names if n.split()]
    return [
        re.sub(r"^[ab]/", "", n) if strip is None else "/".join(n.split("/")[strip:]) or posixpath.basename(n)
        for n in found
        if n != "/dev/null"
    ]


def lands(w: Any, prefix: str, names: list[str]) -> bool:
    """Whether one of `names`, written below `prefix`, is protected."""
    return any(not late() and w.hit(w.normal(posixpath.normpath(posixpath.join(prefix, n)))) for n in names)


def level(args: list[str], short: str, longs: tuple[str, ...]) -> int | None:
    """The strip level an option gives, None when it gives none."""
    given = [v for v in option_values(args, short, longs) if v.isdigit()]
    return int(given[-1]) if given else None


def patched(w: Any, tokens: list[str], env: dict[str, str], prefix: str = "", strip: int | None = None) -> bool:
    """Whether a patch file named by one of `tokens` changes a protected path."""
    return any(lands(w, prefix, patch_names(text, strip)) for token in tokens for text in contents(w, token, env))


def apply(w: Any, args: list[str], env: dict[str, str]) -> bool:
    """`git apply` and `git am`: the files the patch names, and where `--include` and `--directory` put them."""
    named = option_values(args, "", ("--include", "--directory"))
    if any(w.reaches(t, env, parents=True) for t in named):
        return True
    if (REPORTS & set(args) and "--apply" not in args) or ("--cached" in args and "--index" not in args):
        return False
    given = [*(a for a in args if not a.startswith("-")), *w.reads]
    return patched(w, given, env, strip=level(args, "p", ()))


def patch(w: Any, args: list[str], env: dict[str, str]) -> bool:
    """`patch` given no file of its own: the files the patch names, below `-d DIR` or the working folder.

    A file, `-o` or `-d` on the line is judged as every `patch` argument is.
    """
    given = option_values(args, "i", ("--input",))
    moved = option_values(args, "d", ("--directory",))
    taken = {v for letter in _PATCH_VALUED for v in option_values(args, letter, ())}
    taken |= {*given, *moved, *option_values(args, "", ("--output", "--strip", "--fuzz"))}
    if "--dry-run" in args or any(not a.startswith("-") and a not in taken for a in values(args)):
        return False
    prefix = w._path(moved[-1] if moved else ".", env)[0]
    return patched(w, [*given, *w.reads], env, prefix, level(args, "p", ("--strip",)))


def tree(w: Any, *argv: str) -> bool:
    """Whether a read-only git listing names a protected path; one that fails or does not finish says nothing."""
    folder = None if shut() else _folder(w)
    if folder is None:
        return False
    try:
        done = subprocess.run(  # noqa: S603 -- git itself, listing names; refs and paths are arguments, no filter or monitor runs
            ["git", "-C", folder, "-c", "core.fsmonitor=false", *argv],  # noqa: S607
            capture_output=True,
            timeout=left(),
            check=False,
            # no lazy fetch, and no transport at all: a partial clone's remote may be a program
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    names = done.stdout.decode("utf-8", "replace").split("\0") if done.returncode == 0 else []
    return lands(w, "", [n.strip("\n") for n in names if n.strip("\n")])


def differs(w: Any, ref: str, paths: list[str]) -> bool:
    """Whether writing `paths` as `ref` has them changes a protected file the index holds another way."""
    if ref.startswith("-") or not paths:
        return False
    quiet = ("--cached", "--no-ext-diff", "--no-textconv", "--name-only", "--no-renames", "--no-relative", "-z")
    return tree(w, "diff", *quiet, ref, "--", *paths)


def committed(w: Any, args: list[str]) -> bool:
    """Whether a commit `git format-patch ARGS` turns into a patch changes a protected file."""
    dash = args.index("--") if "--" in args else len(args)
    count = [a for a in args[:dash] if re.fullmatch(r"-\d+", a)]
    revs = [a for a in args[:dash] if not a.startswith("-")]
    if not count and len(revs) == 1 and ".." not in revs[0] and "--root" not in args:
        revs = [f"{revs[0]}..HEAD"]
    # nothing the repository configures may run: no signature check, outside diff or merge driver (`format-patch` skips merges)
    quiet = ("--no-show-signature", "--no-ext-diff", "--no-textconv", "--no-merges", "--no-renames")
    return tree(w, "log", *quiet, "--name-only", "--format=", "-z", *count, *revs, "--", *args[dash + 1 :])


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


def members(path: str) -> list[str]:
    """The names an archive holds (none for a file that is no archive), as far as the time allows."""
    names: list[str] = []
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as packed:
                return packed.namelist()
        with Timed(path) as raw, tarfile.open(fileobj=raw, mode="r|") as held:
            names.extend(info.name for info in held)
    except Exception:  # noqa: BLE001 -- a damaged or foreign file, or time up: what was listed is judged
        return names
    return names


def _excluded(name: str, patterns: list[str] | tuple[str, ...], *, anywhere: bool) -> bool:
    """`unzip -x` matches a whole name; `tar --exclude` any run of its folders, and what is below."""
    if not patterns:
        return False
    parts = name.split("/")
    size = len(parts)
    spans = ((a, b) for a in range(size) for b in range(a + 1, size + 1)) if anywhere else iter([(0, size)])
    for i, j in spans:
        if late():
            return True  # past the budget nothing more is judged
        if any(fnmatchcase("/".join(parts[i:j]), p) for p in patterns):
            return True
    return False


class Extract(NamedTuple):
    """What an extraction writes: where, from which archives, limited to and leaving out which members."""

    dest: str
    members: list[str]
    archives: list[str]
    excluded: list[str] | tuple[str, ...] = ()
    strip: int = 0
    zipped: bool = False  # `unzip`: it adds `.zip` to a name, and `-x` matches a whole name


def unpacks(w: Any, what: Extract, env: dict[str, str]) -> bool:
    """Whether extracting writes a protected path."""
    prefix = w._path(what.dest, env)[0]
    for word in what.archives:
        for path in files(w, word, env) or (files(w, f"{word}.zip", env) if what.zipped else []):
            names = members(path) if take("archive", path) else []
            if what.members:
                names = [n for n in names if any(fnmatchcase(n, m) or _below(n, m) for m in what.members)]
            names = [n for n in names if not _excluded(n, what.excluded, anywhere=not what.zipped)]
            if lands(w, prefix, [kept for n in names if (kept := "/".join(n.split("/")[what.strip :]))]):
                return True
    return False


def _below(name: str, folder: str) -> bool:
    return name.startswith(f"{folder.rstrip('/')}/")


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
    return unpacks(w, Extract(dest, [], rest[1:2]), env)
