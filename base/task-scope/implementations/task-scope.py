#!/bin/sh
# fmt: off
"exec" "$(command -v python3 || command -v python)" "$0" "$@"
# fmt: on
# Best-effort shell guard for task-scope: refuse a shell command that writes, deletes or moves a path outside the scope.
# The turn's-end gate is the backstop for every shell form this does not read (see task-scope-gate.py).

import itertools
import os
import posixpath
import re
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import taskscope as ts
from chock_shellparse import Cmd, git_parts
from folders import walk

UNREAD = re.compile(r"[$`*?\[{~]")  # a path the shell expands: the guard cannot name the file
SED_SCRIPT_FLAGS = ("-e", "-f", "--expression", "--file")
RESTORE_VALUE_FLAGS = ("-s", "--source")


def operands(args: list[str]) -> list[str]:
    """The arguments that are not options; everything after `--` is an operand."""
    out, done = [], False
    for arg in args:
        if done or not arg.startswith("-"):
            out.append(arg)
        elif arg == "--":
            done = True
    return out


def sed_targets(args: list[str]) -> list[str]:
    in_place = any(re.fullmatch(r"-[A-Za-z]*i.*|--in-place.*", arg) for arg in args)
    names = operands(args)
    scripted = any(arg in SED_SCRIPT_FLAGS or arg.startswith(("--expression=", "--file=")) for arg in args)
    return names if scripted else names[1:] if in_place else []


HEAD_REVS = ("HEAD", "@")


def checkout_targets(sub: str, rest: list[str]) -> list[str]:
    """The paths `git checkout|restore` takes from a source other than HEAD or the index; those two are a revert."""
    if sub == "checkout":
        if "--" not in rest:
            return []
        at = rest.index("--")
        rev = next((a for a in rest[:at] if not a.startswith("-")), "HEAD")
        return [] if rev in HEAD_REVS else rest[at + 1 :]
    skip, source, out = False, "HEAD", []
    for arg in rest:
        if skip:
            skip, source = False, arg
        elif arg in RESTORE_VALUE_FLAGS:
            skip = True
        elif arg.startswith("--source="):
            source = arg.split("=", 1)[1]
        elif not arg.startswith("-"):
            out.append(arg)
    return [] if source in HEAD_REVS else out


def targets(cmd: Cmd) -> list[str]:
    """The paths one command may change, for the forms the policy reads; reads (cat, grep, cp FROM it) are not here."""
    found = list(cmd.writes)
    args, name = cmd.args, cmd.name
    if name == "tee":
        found += operands(args)
    elif name == "sed":
        found += sed_targets(args)
    elif name in ("cp", "install"):
        dest = next((a.split("=", 1)[1] for a in args if a.startswith("--target-directory=")), "")
        found += [dest] if dest else operands(args)[-1:]
    elif name in ("mv", "rm", "unlink"):
        found += operands(args)
    elif name == "git":
        sub, _, rest = git_parts(args)
        if sub in ("mv", "rm"):
            found += operands(rest)
        elif sub in ("checkout", "restore"):
            found += checkout_targets(sub, rest)
    return found


def untracked(root: Path, path: str) -> bool:
    """A file HEAD does not hold: removing it undoes a change, so removing it is how the agent obeys a refusal."""
    return ts.head_blob(root, path) is None and (root / path).exists()


def top_and_prefix() -> tuple[Path, str]:
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel", "--show-prefix"],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    rows = top.stdout.splitlines()
    if top.returncode != 0 or not rows:
        return Path.cwd(), ""
    return Path(rows[0]), rows[1] if len(rows) > 1 else ""


def judges(root: Path) -> list[tuple[Path, ts.Scope]]:
    """The scopes that bind work started in `root`: its own, and that of each repository it is nested in."""
    tops = [root, *(up for up in root.parents if (up / ".git").exists() and common_dir(up) != common_dir(root))]
    return [(top, scope) for top in tops if (scope := ts.read_scope(top)) is not None]


def common_dir(top: Path) -> str:
    """What a repository and its linked worktrees share."""
    found = subprocess.run(
        ["git", "rev-parse", "--git-common-dir"],  # noqa: S607
        cwd=top,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return os.path.realpath(os.path.join(top, found.stdout.strip()))


def judged(top: Path, scope: ts.Scope, full: str, *, removes: bool, start: Path) -> str | None:
    """Why the absolute path `full`, inside `top`, is outside that repository's scope; None when it is not."""
    path = ts.relative(top, full)
    if not path:
        return ". (the repository root)"
    reverted = removes and untracked(top, path)
    if reverted and top != start and (inner := ts.relative(start, full)):
        reverted = ts.head_blob(start, inner) is None
    if ts.is_scope_file(path) or reverted:
        return None  # the scope file is the other guards' to protect; removing a new file is a revert
    probe = f"{path}/x" if (top / path).is_dir() else path
    found = ts.judge(top, scope, [probe])
    return found[0].replace(probe, path, 1) if found else None


def check(raw: str) -> str | None:
    root, prefix = top_and_prefix()
    bound = judges(root)
    if not bound:
        return None
    start = (root / prefix).as_posix()
    outermost = bound[-1][0]
    outside: dict[str, ts.Scope] = {}
    for cmd, folders in walk(raw, start):
        removes = cmd.name in ("rm", "unlink") or (cmd.name == "git" and git_parts(cmd.args)[0] == "rm")
        for given, folder in itertools.product(targets(cmd), folders):
            if not given or UNREAD.search(given):
                continue
            absolute = ts.is_absolute(given)
            full = posixpath.normpath((given if absolute else f"{folder}/{given}").replace("\\", "/"))
            inside = [(top, scope) for top, scope in bound if ts.relative(top, full) is not None]
            if not inside and not absolute and ts.relative(outermost, folder) is not None:
                outside[f"{given} (leaves the repository)"] = bound[0][1]
            for top, scope in inside:  # outside every repository: not a change to one
                if why := judged(top, scope, full, removes=removes, start=root):
                    outside[why] = scope
    return ts.refusal(next(iter(outside.values())), sorted(outside)) if outside else None


def run(argv: list[str]) -> int:
    """Exit 1 blocks, 2 reports a guard fault (never a verdict), 0 allows."""
    try:
        reason = check(os.environ.get("CHOCK_RAW_COMMAND") or shlex.join(argv))
    except Exception as exc:  # noqa: BLE001 -- a guard fault must not look like a block
        print(f"task-scope: internal error ({type(exc).__name__}); command not checked", file=sys.stderr)
        return 2
    if reason:
        print(f"BLOCKED: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
