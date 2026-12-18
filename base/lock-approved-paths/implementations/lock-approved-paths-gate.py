#!/usr/bin/env python3
"""Refuse an edit, delete or rename of a path listed in .chock/approved-paths, read from the trusted baseline."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

LIST = ".chock/approved-paths"
BLOCK, UNJUDGED = 1, 2
STAGED_EVENTS = frozenset({"commit", "agent-commit"})
EVENTS = STAGED_EVENTS | {"ci", "tool_use"}
#: Events where the agent may have staged the change: the list itself is then locked too.
AGENT_EVENTS = frozenset({"agent-commit", "tool_use"})
GIT_TIMEOUT = 25
MAX_LIST_BYTES = 1 << 18
MAX_ENTRIES = 5000
SHOWN = 12
BASE_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")


class GateError(RuntimeError):
    """The change or the list cannot be read, so it cannot be judged."""


def git(root: Path, *args: str) -> bytes:
    """Output of a git command run in `root`; GateError when git fails or is not there."""
    try:
        proc = subprocess.run(  # noqa: S603 -- fixed argv, no shell
            ["git", "-c", "core.quotePath=false", *args],  # noqa: S607
            cwd=root,
            capture_output=True,
            timeout=GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        msg = f"git {args[0]} could not run ({type(exc).__name__})"
        raise GateError(msg) from None
    if proc.returncode != 0:
        msg = f"git {args[0]} failed: {proc.stderr.decode('utf-8', 'replace').strip()[:200]}"
        raise GateError(msg)
    return proc.stdout


def resolves(root: Path, ref: str) -> bool:
    try:
        git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    except GateError:
        return False
    return True


def exists_at(root: Path, ref: str, path: str) -> bool:
    try:
        git(root, "cat-file", "-e", f"{ref}:{path}")
    except GateError:
        return False
    return True


def glob_regex(entry: str) -> re.Pattern[str]:
    """`*` and `?` stay in one path segment, `**` crosses them, a trailing `/` is a folder and all under it."""
    folder = entry.endswith("/")
    out, i, body = [], 0, entry.rstrip("/")
    while i < len(body):
        if body.startswith("**", i):
            out.append(".*")
            i += 2
        else:
            ch = body[i]
            out.append("[^/]*" if ch == "*" else "[^/]" if ch == "?" else re.escape(ch))
            i += 1
    return re.compile("".join(out) + ("/.*" if folder else ""), re.DOTALL)


def parse_list(text: str) -> list[re.Pattern[str]]:
    """One glob per line; blank lines and `#` comments are skipped."""
    entries = [ln.strip().removeprefix("./") for ln in text.splitlines()]
    entries = [e for e in entries if e and not e.startswith("#")]
    if len(entries) > MAX_ENTRIES:
        msg = f"{LIST} has more than {MAX_ENTRIES} entries"
        raise GateError(msg)
    return [glob_regex(e) for e in entries]


def trusted_list(root: Path, ref: str) -> list[re.Pattern[str]]:
    """The approved-path globs as `ref` holds them; none when `ref` has no list."""
    if not exists_at(root, ref, LIST):
        return []
    raw = git(root, "show", f"{ref}:{LIST}")
    if len(raw) > MAX_LIST_BYTES:
        msg = f"{LIST} is over {MAX_LIST_BYTES} bytes"
        raise GateError(msg)
    return parse_list(raw.decode("utf-8", errors="replace"))


def ci_base(root: Path) -> tuple[str, list[str]] | None:
    """(ref holding the trusted list, diff range) for CI: the pull request's base branch, else the parent commit."""
    name = os.environ.get("GITHUB_BASE_REF", "").strip()
    if name:
        ref = f"origin/{name}"
        if not BASE_REF.fullmatch(name) or not resolves(root, ref):
            msg = f"base ref {ref!r} does not resolve; fetch it (actions/checkout fetch-depth: 0)"
            raise GateError(msg)
        return ref, [f"{ref}...HEAD"]
    if resolves(root, "HEAD^1"):
        return "HEAD^1", ["HEAD^1", "HEAD"]
    if git(root, "rev-parse", "--is-shallow-repository").strip() == b"true":
        msg = "a shallow checkout has no parent to compare with; fetch more history (actions/checkout fetch-depth: 0)"
        raise GateError(msg)
    return None


def name_status(root: Path, *span: str) -> list[tuple[str, str]]:
    """(status letter, path) of each changed path; a rename reads as a delete and an add."""
    raw = git(root, "diff", "--name-status", "--no-renames", "--no-ext-diff", "--no-textconv", "-z", *span)
    tokens = raw.decode("utf-8", errors="replace").split("\0")
    return [(tokens[i][:1], tokens[i + 1]) for i in range(0, len(tokens) - 1, 2)]


def repo_path(root: Path, path: str) -> str | None:
    """`path` relative to the repository, or None when it is outside it."""
    if not os.path.isabs(path):
        return os.path.normpath(path).replace(os.sep, "/")
    try:
        return Path(os.path.normpath(path)).relative_to(os.path.realpath(root)).as_posix()
    except ValueError:
        return None


def judge(root: Path, event: str, payload: dict) -> list[str]:
    """Findings, one per locked path the change touches."""
    if event == "ci":
        base = ci_base(root)
        if base is None:
            return []
        ref, span = base
        changed = name_status(root, *span)
    else:
        ref = "HEAD"
        if event in STAGED_EVENTS:
            changed = name_status(root, "--cached")
        else:
            writes = payload.get("writes") or {}
            rels = [repo_path(root, p) for p in writes]
            changed = [("M", p) for p in rels if p and exists_at(root, ref, p)]
    locked = trusted_list(root, ref)
    found = []
    for status, path in changed:
        if path == LIST and event in AGENT_EVENTS and exists_at(root, ref, path):
            found.append(f"{path}: the approval list is a person's to change")
        elif any(g.fullmatch(path) for g in locked) and status != "A" and exists_at(root, ref, path):
            verb = {"D": "deleted or renamed", "M": "edited", "T": "changed in type"}.get(status, "changed")
            found.append(f"{path}: approved, but {verb}")
    return found


def main() -> int:
    """Exit 1 when the change touches an approved path, 2 when it cannot be judged."""
    try:
        payload = json.load(sys.stdin)
        root = Path(payload.get("repo_root") or ".")
        event = str(payload.get("event", ""))
        if event not in EVENTS:
            msg = f"event {event!r} is not one this gate judges"
            raise ValueError(msg)
        found = judge(root, event, payload)
    except (GateError, ValueError, AttributeError, TypeError, OSError) as exc:
        print(
            f"lock-approved-paths: could not read the change ({type(exc).__name__}: {exc}); refusing to guess",
            file=sys.stderr,
        )
        return UNJUDGED
    if not found:
        return 0
    print("lock-approved-paths: this change touches a path listed as approved (refused):", file=sys.stderr)
    print("\n".join(f"  {line}" for line in found[:SHOWN]), file=sys.stderr)
    if len(found) > SHOWN:
        print(f"  ... and {len(found) - SHOWN} more", file=sys.stderr)
    print(
        f"Leave the path as approved; add a new file beside it instead. Only a person changes {LIST}, "
        "and the version on the base branch decides in CI.",
        file=sys.stderr,
    )
    return BLOCK


if __name__ == "__main__":
    sys.exit(main())
