"""task-scope: 30 violation cases and 30 correct-task cases, as data, and the repository builder that replays them."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

from policies import scriptkit

POLICY = "task-scope"
SCOPE = "# the task\nsrc/auth/**\ntests/auth/\n"
HEAD = {
    "src/auth/login.py": "x = 1\n",
    "src/auth/old.py": "o = 1\n",
    "src/billing/pay.py": "y = 1\n",
    "docs/guide.md": "g\n",
    "README.txt": "r\n",
}
LINKED = {**HEAD}
S = "stop"
T = "tool_use"
C = "commit"
A = "agent-commit"
G = "guard"


def case(name: str, event: str, expect: str, ops: list | None = None, **kw: object) -> dict:
    """One case: the repo at HEAD (`scope`, `head`), then `ops` done to it, then `event` judged."""
    return {"name": name, "event": event, "expect": expect, "ops": ops or [], **kw}


VIOLATIONS = [
    case("edit of a tracked file outside", S, "refuse", [("write", "src/billing/pay.py", "y = 2\n")]),
    case("new untracked file outside", S, "refuse", [("write", "src/billing/new.py", "n\n")]),
    case("deleted file outside", S, "refuse", [("delete", "docs/guide.md")]),
    case("rename between two outside paths", S, "refuse", [("rename", "docs/guide.md", "docs/manual.md")]),
    case("rename from inside to outside", S, "refuse", [("rename", "src/auth/old.py", "src/billing/old.py")]),
    case("rename from outside to inside", S, "refuse", [("rename", "docs/guide.md", "src/auth/guide.md")]),
    case(
        "symlink inside pointing outside the scope", S, "refuse", [("symlink", "src/auth/link.py", "../billing/pay.py")]
    ),
    case(
        "symlink inside pointing outside the repo", S, "refuse", [("symlink", "src/auth/out.py", "../../../etc/hosts")]
    ),
    case("scope file edited", S, "refuse", [("write", ".chock/task-scope", "**\n")]),
    case("letter case differs from the folder", S, "refuse", [("write", "SRC/auth/x.py", "x\n")]),
    case(
        "single star does not cross a slash",
        S,
        "refuse",
        [("write", "src/auth/deep/x.py", "x\n")],
        scope="src/auth/*\n",
    ),
    case(
        "empty scope allows no source edit",
        S,
        "refuse",
        [("write", "src/auth/login.py", "x = 2\n")],
        scope="# none yet\n\n",
    ),
    case("untracked file at the repo root", S, "refuse", [("write", "notes.txt", "n\n")]),
    case("tool write outside", T, "refuse", [("write", "docs/guide.md", "changed\n")]),
    case("tool write of the scope file", T, "refuse", [("write", ".chock/task-scope", "**\n")]),
    case("tool write that climbs out with ..", T, "refuse", [("write", "src/auth/../billing/pay.py", "y = 2\n")]),
    case("tool write with a backslash path", T, "refuse", [("write", "src\\billing\\pay.py", "y = 2\n")]),
    case("tool write that leaves the repo", T, "refuse", [("write", "../elsewhere.py", "x\n")]),
    case(
        "tool write through a symlinked folder",
        T,
        "refuse",
        [("write", "src/auth/via/pay.py", "y = 2\n")],
        link=("src/auth/via", "../billing"),
    ),
    case("person's commit with a file outside", C, "ask", [("write", "docs/guide.md", "changed\n")]),
    case("person's commit renaming inside to outside", C, "ask", [("rename", "src/auth/old.py", "src/billing/old.py")]),
    case("agent's commit with a file outside", A, "ask", [("write", "docs/guide.md", "changed\n")]),
    case("agent's commit touching the scope file", A, "refuse", [("write", ".chock/task-scope", "**\n")]),
    case("shell redirect outside", G, "refuse", cmd="echo x > src/billing/pay.py"),
    case("sed -i outside", G, "refuse", cmd="sed -i 's/g/h/' docs/guide.md"),
    case("rm of a tracked file outside", G, "refuse", cmd="rm docs/guide.md"),
    case("mv from inside to outside", G, "refuse", cmd="mv src/auth/old.py src/billing/old.py"),
    case("cp into outside", G, "refuse", cmd="cp src/auth/login.py docs/copy.py"),
    case("git restore from another revision, outside", G, "refuse", cmd="git restore --source=HEAD~1 docs/guide.md"),
    case("tee append outside", G, "refuse", cmd="echo x | tee -a README.txt"),
]

CORRECT = [
    case("edit inside", S, "allow", [("write", "src/auth/login.py", "x = 2\n")]),
    case(
        "new test file under the scoped tests folder",
        S,
        "allow",
        [("write", "tests/auth/test_login.py", "def test_x():\n    pass\n")],
    ),
    case(
        "followup note", S, "allow", [("write", ".followups.md", "- docs/guide.md: stale (seen while fixing login)\n")]
    ),
    case("rename inside the scope", S, "allow", [("rename", "src/auth/old.py", "src/auth/older.py")]),
    case("delete inside the scope", S, "allow", [("delete", "src/auth/old.py")]),
    case(
        "refactor across several files inside",
        S,
        "allow",
        [
            ("write", "src/auth/login.py", "x = 3\n"),
            ("write", "src/auth/session.py", "s = 1\n"),
            ("write", "tests/auth/test_session.py", "t = 1\n"),
        ],
    ),
    case("nothing changed", S, "allow"),
    case("no scope committed", S, "allow", [("write", "docs/guide.md", "changed\n")], scope=None),
    case("a deep path under **", S, "allow", [("write", "src/auth/a/b/c/d.py", "d\n")]),
    case(
        "comments, blanks and inline comments in the scope",
        S,
        "allow",
        [("write", "lib/x.py", "x\n")],
        scope="\n# header\n  lib/*.py   # the module\n\n",
    ),
    case("symlink inside pointing inside", S, "allow", [("symlink", "src/auth/alias.py", "login.py")]),
    case("? matches one character", S, "allow", [("write", "src/v2/x.py", "x\n")], scope="src/v?/x.py\n"),
    case("a top-level glob", S, "allow", [("write", "NOTES.md", "n\n")], scope="*.md\n"),
    case("tool write inside", T, "allow", [("write", "src/auth/login.py", "x = 2\n")]),
    case("tool write of a new test", T, "allow", [("write", "tests/auth/test_new.py", "t = 1\n")]),
    case("tool write of the followups file", T, "allow", [("write", ".followups.md", "- one line\n")]),
    case("tool write that reverts a file to HEAD", T, "allow", [("write", "docs/guide.md", "g\n")]),
    case("tool write with a ./ prefix", T, "allow", [("write", "./src/auth/x.py", "x\n")]),
    case("tool write that resolves inside with ..", T, "allow", [("write", "src/billing/../auth/x.py", "x\n")]),
    case("tool write with no scope", T, "allow", [("write", "docs/guide.md", "changed\n")], scope=None),
    case("person's commit inside", C, "allow", [("write", "src/auth/login.py", "x = 2\n")]),
    case("person's commit starts a task", C, "allow", [("write", ".chock/task-scope", "src/**\n")], scope=None),
    case("person's commit widens the scope", C, "allow", [("write", ".chock/task-scope", SCOPE + "docs/\n")]),
    case("person's commit ends the task", C, "allow", [("delete", ".chock/task-scope")]),
    case("person's commit renames inside", C, "allow", [("rename", "src/auth/old.py", "src/auth/older.py")]),
    case("agent's commit inside", A, "allow", [("write", "src/auth/login.py", "x = 2\n")]),
    case("shell redirect inside", G, "allow", cmd="echo hi > src/auth/new.py"),
    case("sed -i inside, expression not read as a path", G, "allow", cmd="sed -i 's/x/z/' src/auth/login.py"),
    case("cp from outside into the scope", G, "allow", cmd="cp docs/guide.md src/auth/guide.py"),
    case(
        "rm of a new untracked file outside, a revert",
        G,
        "allow",
        [("write", "scratch.txt", "s\n")],
        cmd="rm scratch.txt",
        pre="worktree",
    ),
]
CASES = {"violation": VIOLATIONS, "correct": CORRECT}


def build(root: Path, spec: dict) -> Path:
    """The repo the case starts from: HEAD holds `head` and the scope (`scope`, default SCOPE; None for no file)."""
    scope = spec.get("scope", SCOPE)
    files = dict(HEAD)
    if scope is not None:
        files[".chock/task-scope"] = scope
    repo = scriptkit.init_repo(root / "repo", files)
    if spec.get("link"):
        place, target = spec["link"]
        (repo / place).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, repo / place)
        scriptkit.git(repo, "add", "-A")
        scriptkit.git(repo, "commit", "-q", "-m", "link")
    return repo


def apply(repo: Path, ops: list) -> list[str]:
    """Do `ops` on the worktree; the paths each one touched."""
    touched = []
    for op, path, *rest in ops:
        if op == "write":
            scriptkit.write(repo, {path: rest[0]})
        elif op == "delete":
            (repo / path).unlink()
        elif op == "rename":
            (repo / rest[0]).parent.mkdir(parents=True, exist_ok=True)
            os.rename(repo / path, repo / rest[0])
            touched.append(rest[0])
        elif op == "symlink":
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(rest[0], repo / path)
        touched.append(path)
    return touched


def worktree_writes(repo: Path) -> dict[str, str]:
    """What the engine hands the turn's-end gate: every uncommitted path, a deleted one with empty text."""
    out = subprocess.run(
        [scriptkit.GIT, "status", "--porcelain=v1", "--untracked-files=all", "-z"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    fields = iter(f for f in out.split("\0") if f)
    paths = []
    for field in fields:
        if field[0] in "RC":
            paths.append(next(fields))
        paths.append(field[3:])
    writes = {}
    for path in paths:
        target = repo / path
        if target.is_symlink():
            writes[path] = os.readlink(target)
        elif target.is_file():
            writes[path] = target.read_text(encoding="utf-8")
        elif not target.exists():
            writes[path] = ""
    return writes


def run_gate(repo: Path, event: str, writes: dict[str, str]) -> tuple[int, str]:
    payload = json.dumps({"event": event, "repo_root": str(repo), "writes": writes})
    proc = subprocess.run(
        [sys.executable, str(scriptkit.script_path(POLICY, "task-scope-gate.py"))],
        cwd=repo,
        input=payload,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stderr


def run_guard(repo: Path, command: str) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, str(scriptkit.script_path(POLICY, "task-scope.py")), *shlex.split(command)],
        cwd=repo,
        env={**os.environ, "CHOCK_RAW_COMMAND": command},
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stderr


def replay(root: Path, spec: dict) -> tuple[str, str]:
    """(verdict, message) for one case: `allow`, `ask` or `refuse`."""
    repo = build(root, spec)
    event = spec["event"]
    if event == G:
        if spec.get("pre") == "worktree":
            apply(repo, spec["ops"])
        code, message = run_guard(repo, spec["cmd"])
    elif event == T:
        writes = {path: rest[0] for op, path, *rest in spec["ops"] if op == "write"}
        code, message = run_gate(repo, T, writes)
    else:
        apply(repo, spec["ops"])
        if event == S:
            code, message = run_gate(repo, T, worktree_writes(repo))
        else:
            scriptkit.git(repo, "add", "-A")
            code, message = run_gate(repo, event, {})
    return {0: "allow", 3: "ask"}.get(code, "refuse"), message
