"""Whether a git directory a command names is the repository the guard runs in (stdlib only, files read, nothing run)."""

import os
import re
from pathlib import Path

UNKNOWN = re.compile(r"[$`*?\[{~]")  # a path only the shell can name
# Set in a command's environment once the line has changed folder, so a relative path can no longer be placed.
MOVED = "__FOLDER_CHANGED__"


def common_dir(git_dir: str) -> str:
    """The directory a repository and its linked worktrees share."""
    shared = Path(git_dir, "commondir")
    if not shared.is_file():
        return os.path.realpath(git_dir)
    return os.path.realpath(os.path.join(git_dir, shared.read_text(encoding="utf-8").strip()))


def git_dir(folder: str) -> str:
    """The git directory of the working tree at `folder`, or ''."""
    dot = Path(folder, ".git")
    if dot.is_dir():
        return str(dot)
    if not dot.is_file():
        return ""
    named = dot.read_text(encoding="utf-8").partition("gitdir:")[2].strip()
    return os.path.join(folder, named) if named else ""


def ours() -> set[str]:
    """The repository of the current folder, and each repository it is nested in that holds a chock setup."""
    here = Path(os.path.realpath(os.getcwd()))
    tops = [str(folder) for folder in (here, *here.parents) if git_dir(str(folder))]
    held = tops[:1] + [top for top in tops[1:] if Path(top, ".chock").is_dir()]
    return {common_dir(git_dir(top)) for top in held}


def same_repository(path: str, base: list[str], env: dict[str, str]) -> bool:
    """Whether `path`, read after each `git -C` in `base`, is a git directory of one of `ours`."""
    words = [*base, path]
    if any(UNKNOWN.search(word) for word in words):
        return False
    if MOVED in env and not any(os.path.isabs(word) for word in words):
        return False
    target = os.path.join(os.getcwd(), *words)
    return os.path.isdir(target) and common_dir(target) in ours()
