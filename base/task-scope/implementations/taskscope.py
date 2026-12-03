"""task-scope: the scope file, its glob language and the judging rules the guard and the gate share (stdlib only)."""

from __future__ import annotations

import os
import posixpath
import re
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

SCOPE_FILE = ".chock/task-scope"
FOLLOWUPS = ".followups.md"
_REGULAR_MODES = ("100644", "100755")
_GIT_SECONDS = 10


class ScopeError(Exception):
    """The scope in HEAD cannot be read, so nothing can be judged against it."""


def normalise(raw: str) -> str | None:
    """A repo-relative path: `\\` read as `/`, `.` and duplicate `/` dropped, `..` resolved; None when it leaves the repo."""
    parts: list[str] = []
    for part in raw.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part != "..":
            parts.append(part)
        elif parts:
            parts.pop()
        else:
            return None
    return "/".join(parts)


_ABSOLUTE = re.compile(r"^(?:[/\\]|[A-Za-z]:[/\\])")


def is_absolute(raw: str) -> bool:
    """A POSIX (`/x`), Windows drive (`C:/x`) or backslash-rooted path."""
    return _ABSOLUTE.match(raw) is not None


def relative(root: Path, raw: str) -> str | None:
    """`raw` repo-relative: an absolute path inside `root` is made relative first; None when it leaves the repo."""
    if not is_absolute(raw):
        return normalise(raw)
    flat = posixpath.normpath(raw.replace("\\", "/"))
    for base in (Path(root), Path(root).resolve()):
        top = base.as_posix().rstrip("/")
        if flat == top:
            return ""
        if flat.startswith(top + "/"):
            return normalise(flat[len(top) + 1 :])
    return None


def outside_repo(root: Path, raw: str) -> bool:
    """An absolute path that lies outside the repository: not this policy's to judge."""
    return is_absolute(raw) and relative(root, raw) is None


class Glob(NamedTuple):
    text: str
    segments: tuple[str, ...]


def parse_glob(line: str) -> Glob | None:
    """One scope line as a glob; None for a blank line, a comment, or a glob that names the repo root or leaves it."""
    text = line.split("#", 1)[0].strip()
    if not text:
        return None
    flat = normalise(text)
    if not flat:
        return None
    segments = tuple(flat.split("/"))
    if text.replace("\\", "/").endswith("/"):
        segments += ("**", "*")  # a folder: everything under it, at least one segment down
    return Glob(text, segments)


@lru_cache(maxsize=512)
def _segment(text: str, *, fold: bool) -> re.Pattern[str]:
    out = []
    for char in re.sub(r"\*+", "*", text):
        out.append("[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char))
    return re.compile("".join(out), re.IGNORECASE if fold else 0)


def _match(glob: tuple[str, ...], path: tuple[str, ...], *, fold: bool) -> bool:
    @lru_cache(maxsize=None)
    def go(i: int, j: int) -> bool:
        if i == len(glob):
            return j == len(path)
        if glob[i] == "**":
            return any(go(i + 1, k) for k in range(j, len(path) + 1))
        return j < len(path) and _segment(glob[i], fold=fold).fullmatch(path[j]) is not None and go(i + 1, j + 1)

    return go(0, 0)


def matches(globs: list[Glob], path: str, *, fold: bool = False) -> Glob | None:
    """The first glob that matches the normalised `path`; case-sensitive unless `fold`."""
    parts = tuple(path.split("/"))
    return next((glob for glob in globs if _match(glob.segments, parts, fold=fold)), None)


class Scope(NamedTuple):
    globs: list[Glob]

    def allows(self, path: str) -> bool:
        return path == FOLLOWUPS or matches(self.globs, path) is not None


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 -- git with fixed arguments
        ["git", *args],  # noqa: S607
        cwd=root,
        capture_output=True,
        timeout=_GIT_SECONDS,
        check=False,
    )


def read_scope(root: Path) -> Scope | None:
    """The scope committed at HEAD; None when there is no HEAD or HEAD holds no `.chock/task-scope`."""
    try:
        if _git(root, "rev-parse", "--verify", "-q", "HEAD").returncode != 0:
            return None
        listed = _git(root, "ls-tree", "HEAD", "--", SCOPE_FILE)
        if listed.returncode != 0:
            raise ScopeError(f"git ls-tree failed: {listed.stderr.decode(errors='replace').strip()[:200]}")  # noqa: TRY003
        row = listed.stdout.decode(errors="replace").strip()
        if not row:
            return None
        if row.split(None, 1)[0] not in _REGULAR_MODES:
            raise ScopeError(f"{SCOPE_FILE} in HEAD is not a regular file")  # noqa: TRY003
        shown = _git(root, "show", f"HEAD:./{SCOPE_FILE}")
        if shown.returncode != 0:
            raise ScopeError(f"git show failed: {shown.stderr.decode(errors='replace').strip()[:200]}")  # noqa: TRY003
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScopeError(f"git could not run ({type(exc).__name__})") from exc  # noqa: TRY003
    lines = shown.stdout.decode("utf-8", errors="replace").splitlines()
    return Scope([glob for line in lines if (glob := parse_glob(line)) is not None])


def head_blob(root: Path, path: str) -> str | None:
    """The text HEAD holds at `path`, or None when HEAD has no such file."""
    try:
        shown = _git(root, "show", f"HEAD:./{path}")
    except (OSError, subprocess.SubprocessError):
        return None
    return shown.stdout.decode("utf-8", errors="replace") if shown.returncode == 0 else None


def is_scope_file(path: str) -> bool:
    """The scope file itself, in any letter case (a case-folding disk would reach it by another spelling)."""
    return path.casefold() == SCOPE_FILE


def resolved(root: Path, path: str) -> str | None:
    """Where `path` really lands once symlinks are followed, repo-relative; None when that is outside the repo."""
    top = os.path.realpath(root)
    real = os.path.realpath(os.path.join(top, path))
    if real == top:
        return ""
    return normalise(os.path.relpath(real, top)) if real.startswith(top + os.sep) else None


def problem(root: Path, scope: Scope, path: str) -> str | None:
    """Why `path` is outside the scope (None when it is inside); `path` is a normalised repo-relative path."""
    target = resolved(root, path)
    if target is None:
        return f"{path} (resolves outside the repository)"
    if not scope.allows(path):
        near = matches(scope.globs, path, fold=True)
        if near is not None:
            return f"{path} (differs only in letter case from the glob {near.text!r}; matching is case-sensitive)"
        return path
    if target != path and not scope.allows(target):
        return f"{path} (a symlink into {target}, which is outside the scope)"
    return None


def judge(root: Path, scope: Scope, paths: list[str]) -> list[str]:
    """What is outside the scope among `paths` (raw paths; the caller drops those outside the repo), one phrase each, sorted."""
    found = []
    for raw in paths:
        path = relative(root, raw)
        if path is None:
            found.append(f"{raw} (leaves the repository)")
        elif path and (why := problem(root, scope, path)):
            found.append(why)
    return sorted(set(found))


def refusal(scope: Scope, outside: list[str]) -> str:
    """What the agent is told: the files, then the three ways forward."""
    if scope.globs:
        where = f"this task's scope ({', '.join(glob.text for glob in scope.globs)})"
    else:
        where = f"this task's scope, which is empty ({SCOPE_FILE} lists no glob, so only {FOLLOWUPS} may change)"
    return (
        f"task-scope: outside {where}: {'; '.join(outside)}. Revert the change, or record the finding as one line "
        f"in {FOLLOWUPS} (what, where, why) and carry on with the task, or ask the person to widen the scope."
    )
