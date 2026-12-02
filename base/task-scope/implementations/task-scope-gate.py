#!/usr/bin/env python3
"""task-scope gate: keep an agent's changes inside the scope a person committed to .chock/task-scope.

Reads {"event", "repo_root", "writes": {path: text}} on stdin. Exit 0 allows, 1 refuses, 3 asks; the reason goes to stderr.
At an agent write and at the turn's end (event `tool_use`) `writes` names the changed files, a deleted one with empty text.
At commit (`commit`, or `agent-commit` when the engine reads the commit as an agent's) the staged change is read from git.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import taskscope as ts

COMMIT_EVENTS = ("commit", "agent-commit")
SCOPE_NOTE = (
    f"task-scope: {ts.SCOPE_FILE} is the task's scope and only a person changes it, from their own shell. Revert your "
    "change to it, and ask the person to widen the scope if the task needs more."
)


def staged_paths(root: Path) -> list[str]:
    """Every path the staged change touches: additions, edits, deletions and both sides of a rename."""
    out = subprocess.run(
        ["git", "diff", "--cached", "--name-status", "--no-renames", "-z"],  # noqa: S607
        cwd=root,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if out.returncode != 0:
        raise ts.ScopeError(f"git diff --cached failed: {out.stderr.decode(errors='replace').strip()[:200]}")  # noqa: TRY003
    fields = out.stdout.decode("utf-8", errors="replace").split("\0")
    return [fields[i + 1] for i in range(0, len(fields) - 1, 2)]


def reverts(root: Path, writes: dict[str, str], raw: str, path: str) -> bool:
    """A write that leaves the file as HEAD holds it undoes a change: it is how the agent obeys the refusal."""
    head = ts.head_blob(root, path)
    return head is not None and writes.get(raw) == head


def decide(payload: dict) -> tuple[int, str]:
    event = str(payload.get("event") or "")
    root = Path(payload.get("repo_root") or ".")
    writes = {str(path): str(text) for path, text in (payload.get("writes") or {}).items()}
    commit = event in COMMIT_EVENTS
    raw = [p for p in (staged_paths(root) if commit else list(writes)) if not ts.outside_repo(root, p)]
    normal = {path: ts.relative(root, path) for path in raw}
    held = [raw_path for raw_path, path in normal.items() if path is not None and ts.is_scope_file(path)]
    if held and (event == "commit" or all(reverts(root, writes, p, ts.relative(root, p) or "") for p in held)):
        normal = {raw_path: path for raw_path, path in normal.items() if raw_path not in held}  # a person's commit
    elif held:
        return 1, SCOPE_NOTE  # an agent's write or commit never changes the scope
    scope = ts.read_scope(root)
    if scope is None:
        return 0, ""
    paths = [
        raw_path for raw_path, path in normal.items() if commit or path is None or not reverts(root, writes, raw_path, path)
    ]
    outside = ts.judge(root, scope, paths)
    if not outside:
        return 0, ""
    message = ts.refusal(scope, outside)
    if commit:
        return 3, f"{message} A person can commit it on purpose from their own shell with CHOCK_ALLOW=task-scope."
    return 1, message


def main() -> int:
    try:
        code, message = decide(json.load(sys.stdin))
    except (ts.ScopeError, OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"task-scope: cannot judge this change ({exc}); refusing rather than allowing it unread.", file=sys.stderr)
        return 1
    if message:
        print(message, file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
