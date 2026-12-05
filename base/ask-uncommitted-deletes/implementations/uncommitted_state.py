"""What git cannot give back: the untracked and the changed files of the repository a command runs in."""

from __future__ import annotations

import os
import subprocess
from typing import NamedTuple

TIMEOUT = 10
UNTRACKED = "??"


def _git(base: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- a fixed git argv; the folder is an argument, never a shell word
        ["git", "-C", base, *args],  # noqa: S607 -- git from PATH, as the runner's own
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
        env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
    )


class Repo(NamedTuple):
    """The repository root and every path git has no committed copy of: root-relative path -> two-letter status."""

    root: str
    changed: dict[str, str]

    def lost(self, rel: str, mode: str, *, deep: bool) -> list[str]:
        """The paths at or (when `deep`) under `rel` that `mode` destroys; "" is the whole repository."""
        under = [p for p in self.changed if p == rel or (deep and (not rel or p.startswith(rel + "/")))]
        tracked = [p for p in under if self.changed[p] != UNTRACKED]
        if mode == "any":
            return under
        return tracked if mode == "both" else [p for p in tracked if self.changed[p][1] != " "]


def load(base: str) -> Repo | None:
    """The repository holding `base`, or None outside one."""
    top = _git(base, "rev-parse", "--show-toplevel")
    if top.returncode:
        return None
    root = os.path.realpath(top.stdout.strip())
    status = _git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames")
    entries = [e for e in status.stdout.split("\0") if e]
    return Repo(root, {e[3:]: e[:2] for e in entries})


def is_commit(base: str, name: str) -> bool:
    """`name` is a branch, tag or commit (so `git checkout name` switches rather than restores a path)."""
    return _git(base, "rev-parse", "--verify", "--quiet", f"{name}^{{commit}}").returncode == 0
