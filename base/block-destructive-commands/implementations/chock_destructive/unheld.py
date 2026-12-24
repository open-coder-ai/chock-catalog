"""truncate, shred, rsync --delete and PowerShell removals aimed at a file git holds no copy of (shared byte for byte).

Words resolve against the folder the guard starts in; a `cd` on the line is not followed. A target the line does not
show, a folder outside a repository and a git that fails all stay silent: these verbs were allowed before.
"""

import os
import subprocess

from chock_shellparse import POWERSHELL_REMOVERS, Cmd, abbreviates, flags_of, operands, positionals

Hit = tuple[str, str] | None
_TIMEOUT = 10
_SIZE = frozenset(("-s", "--size", "-r", "--reference", "-n", "--iterations", "--random-source"))
_PS_PATHS = ("-path", "-literalpath")
_PS_VALUES = ("-include", "-exclude", "-filter", "-erroraction")


def unheld(path: str) -> bool:
    """Whether git sees an untracked or modified file at or under `path`; ignored files are not seen."""
    if not path or "$" in path or "`" in path:
        return False
    path = os.path.expanduser(path)
    git = ["git", "-c", "core.fsmonitor=false", "status", "--porcelain", "--untracked-files=all", "--", path]
    try:
        done = subprocess.run(  # noqa: S603 -- a fixed argv; the path is an argument after `--`, never a shell word
            git,
            capture_output=True,
            timeout=_TIMEOUT,
            check=False,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and bool(done.stdout)


def _rsync(cmd: Cmd) -> list[str]:
    """A local destination that `--delete` prunes; a dry run and a remote destination are not judged."""
    flags, items = flags_of(cmd.args), operands(cmd.args)
    deleting = any(f.startswith("--del") for f in flags)
    if not deleting or "-n" in flags or "--dry-run" in flags or not items or ":" in items[-1]:
        return []
    return items[-1:]


def _removed(args: list[str]) -> list[str]:
    """The paths a Remove-Item names: -Path/-LiteralPath values and bare words, comma lists split."""
    found: list[str] = []
    skip = False
    for arg in args:
        flag, _, value = arg.partition(":") if arg.startswith("-") else (arg, "", "")
        low = flag.lower()
        if skip:
            skip = False
        elif low.startswith("-") and len(low) > 1:
            if value and any(abbreviates(low, p, 2) for p in _PS_PATHS):
                found += value.split(",")
            skip = not value and any(abbreviates(low, p, 3) for p in _PS_VALUES)
        elif not (len(low) == 2 and low.startswith("/")):  # noqa: PLR2004 -- cmd's /s, /q
            found += arg.split(",")
    return [p.replace("\\", "/") for p in found]


def _targets(cmd: Cmd) -> list[str]:
    if cmd.name in ("truncate", "shred"):
        return positionals(cmd.args, _SIZE)
    if cmd.name == "rsync":
        return _rsync(cmd)
    if cmd.name not in POWERSHELL_REMOVERS or any(abbreviates(a.lower(), "-whatif", 3) for a in cmd.args):
        return []
    # Unix rmdir removes only an empty folder.
    recursive = any(a.lower() == "/s" or abbreviates(a.lower(), "-recurse", 2) for a in cmd.args)
    return [] if cmd.name == "rmdir" and not recursive else _removed(cmd.args)


def uncopied(cmd: Cmd) -> Hit:
    if flags_of(cmd.args) & {"--help"}:
        return None
    hit = next((t for t in _targets(cmd) if unheld(t)), None)
    return None if hit is None else ("unheld", f"{cmd.name} on '{hit}'")
