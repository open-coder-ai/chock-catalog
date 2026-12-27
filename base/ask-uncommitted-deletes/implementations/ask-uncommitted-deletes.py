#!/bin/sh
# fmt: off
"exec" "$(command -v python3 || command -v python)" "$0" "$@"
# fmt: on
# Ask before a shell command deletes or overwrites a file git holds no copy of; never refuse.
# Exit 3 asks (the first line printed is the prompt), exit 0 stays silent, exit 2 reports a guard fault.
# CHOCK_CAN_ASK=0 (the client cannot prompt here) lets the command through with a stderr note; unset means it can ask.
# Friction, not a boundary: scripts, find -delete, redirections and a file the agent made itself are out of reach.

from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path

FAULT: ImportError | None = None
try:
    import delete_shapes as shapes
    import uncommitted_state as state
    from chock_shellparse import commands, judged
except ImportError as exc:  # a missing shared module is a fault, never a verdict; run() reports it
    FAULT = exc

ASK = 3
SHOWN = 5
CANNOT_ASK = "0"
WAY_OUT = "Ask the person first, or commit or stash the files before the command runs. The person can run it from their own shell."


def lost(raw: str, cwd: Path) -> tuple[dict[str, str], int]:
    """The files the line destroys (path -> status), and how many files the repository holds that a hidden target could be."""
    repo = state.load(str(cwd))
    plan = list(shapes.plan(commands(raw), str(cwd), state.is_commit)) if repo else []
    found: dict[str, str] = {}
    blind = False
    for target, base in plan:
        paths = shapes.expand(target.word, base)
        blind = blind or paths is None
        for path in paths or []:
            rel = shapes.relative(path, base, repo.root)
            for hit in [] if rel is None else repo.lost(rel, target.mode, deep=target.deep):
                found[hit] = repo.changed[hit]
    return found, len(repo.changed) if blind and repo else 0


def check(raw: str, cwd: Path) -> str | None:
    return judged(lambda: _judge_line(raw, cwd))


def _judge_line(raw: str, cwd: Path) -> str | None:
    """The ask prompt for a command line, or None when it destroys nothing git cannot give back."""
    found, unread = lost(raw, cwd)
    names = [
        f"{p} ({'untracked' if s == state.UNTRACKED else 'uncommitted changes'})" for p, s in sorted(found.items())
    ]
    if names:
        more = f"; and {len(names) - SHOWN} more" if len(names) > SHOWN else ""
        return f"CONFIRM: this command would delete or overwrite files git cannot give back: {', '.join(names[:SHOWN])}{more}. {WAY_OUT}"
    if unread:
        return (
            f"CONFIRM: this command's targets cannot be read here (a variable, a substitution or an xargs list), and the "
            f"repository holds {unread} files that are untracked or modified. {WAY_OUT}"
        )
    return None


def run(argv: list[str]) -> int:
    """Exit 3 asks, 2 reports a guard fault (never a verdict), 0 allows; where the client cannot prompt, 0 with a note."""
    if FAULT is not None:
        print(f"ask-uncommitted-deletes: internal error ({type(FAULT).__name__}); command not checked", file=sys.stderr)
        return 2
    raw = os.environ.get("CHOCK_RAW_COMMAND") or shlex.join(argv)
    try:
        prompt = check(raw, Path.cwd())
    except Exception as exc:  # noqa: BLE001 -- a guard fault must not look like a verdict
        print(f"ask-uncommitted-deletes: internal error ({type(exc).__name__}); command not checked", file=sys.stderr)
        return 2
    if prompt and os.environ.get("CHOCK_CAN_ASK") == CANNOT_ASK:
        print(f"ask-uncommitted-deletes: let through, this client cannot prompt here: {prompt}", file=sys.stderr)
        return 0
    if prompt:
        print(prompt, file=sys.stderr)
    return ASK if prompt else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
