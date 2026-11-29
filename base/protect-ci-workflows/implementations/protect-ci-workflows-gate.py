#!/usr/bin/env python3
"""Ask when an agent's write or commit touches a file that drives CI, hook or bot config; a person's commit is not judged."""

from __future__ import annotations

import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path

ASK, UNREADABLE = 3, 2
# The events judged: the write before it lands (and the turn's end), and a commit the engine reads as an agent's.
JUDGED = ("tool_use", "agent-commit")
# The manifest's gate message, which the engine does not print for a script gate; a test fails on drift.
MESSAGE = (
    "This path is CI, release, hook or dependency-bot configuration: the checks that review an agent's own work. "
    "An agent's change to it needs a person's decision. Say which file should change, what and why, and let the "
    "person approve the edit or make it from their own shell. Where a person cannot be asked, the write is refused: "
    "propose the change instead. At the turn's end this is a reminder that such a file is still changed and "
    "uncommitted. A person's own commit is not judged."
)
GIT_SECONDS = 10
# Every pattern lives in this file beside the script; the code only applies them.
PATHS = json.loads((Path(__file__).parent / "data" / "ci-paths.json").read_text(encoding="utf-8"))
ANYWHERE = re.compile(PATHS["anywhere"])
ROOTED = [re.compile(pattern) for pattern in PATHS["rooted"]]
WORKFLOW = re.compile(PATHS["workflow_dir"])
USES_LOCAL = re.compile(PATHS["uses_local"])
GITLAB_INCLUDE = re.compile(PATHS["gitlab_include_key"])
GITLAB_LOCAL = re.compile(PATHS["gitlab_local"])
GITLAB_ITEM = re.compile(PATHS["gitlab_item"])


def printable(path: str) -> str:
    """A path as one safe line: a control character in a file name never reaches the terminal."""
    return "".join(char if char.isprintable() else "?" for char in path)[:200]


def fold(path: str) -> str:
    """The path as the filesystem reads it: slashes, no `//` or `/./`, no leading `./`, no trailing dots, spaces or stream suffix, lowercase."""
    normal = path.replace("\\", "/")
    while "//" in normal or "/./" in normal:
        normal = normal.replace("//", "/").replace("/./", "/")
    parts = [part.lower().split(":", 1)[0].rstrip(". ") for part in normal.split("/")]
    return "/".join(parts).removeprefix("./").strip("/")


def git(root: str, *args: str) -> str:
    """What git prints in the repository, or nothing where git cannot say."""
    try:
        done = subprocess.run(  # noqa: S603 -- a fixed read-only git argv, no shell
            ["git", "-C", root, *args],  # noqa: S607 -- git from PATH, as the runner uses it
            capture_output=True,
            text=True,
            timeout=GIT_SECONDS,
            check=False,
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout if done.returncode == 0 else ""


def head_text(root: str, path: str) -> str:
    return git(root, "show", f"HEAD:{path}")


def workflows(root: str, writes: dict) -> list[str]:
    """The text of every workflow in HEAD and in the change: the files a `uses: ./dir` is read from."""
    changed = {path for path in writes if WORKFLOW.match(path)}
    names = [name for name in git(root, "ls-tree", "-r", "--name-only", "HEAD", "--", ".github/workflows").splitlines() if WORKFLOW.match(name)]
    texts = [head_text(root, name) for name in names if name not in changed]
    return texts + [str(writes[path]) for path in changed]


def called_actions(root: str, writes: dict) -> set[str]:
    """The `action.yml` paths a workflow runs with `uses: ./dir`: that call is what makes a file an action."""
    called: set[str] = set()
    for text in workflows(root, writes):
        for found in USES_LOCAL.finditer(text):
            folder = fold(found.group(1) or "")
            called.update(f"{folder}/{name}".lstrip("/") for name in PATHS["action_names"])
    return called


def gitlab_includes(root: str, writes: dict) -> list[str]:
    """The local files `.gitlab-ci.yml` includes, from HEAD and from the change: paths or globs."""
    texts = [str(text) for path, text in writes.items() if fold(path) in PATHS["gitlab_roots"]]
    changed = {fold(path) for path in writes}
    texts += [head_text(root, name) for name in PATHS["gitlab_roots"] if name not in changed]
    found: list[str] = []
    for text in texts:
        for key in GITLAB_INCLUDE.finditer(text):
            block = text[key.end() :].split("\n")
            lines = [key.group(1)]
            for line in block:
                if line.strip() and not line.startswith((" ", "\t", "-")) and not line.lstrip().startswith("#"):
                    break
                lines.append(line)
            for line in lines[1:]:
                found += [match.group(1) for match in GITLAB_LOCAL.finditer(line)]
                if item := GITLAB_ITEM.match(line):
                    found.append(item.group(1))
            found += [match.group(1) for match in GITLAB_LOCAL.finditer(lines[0])]
            found += [name for name in (word.strip().strip("[]\"' ") for word in lines[0].split(",")) if name.endswith((".yml", ".yaml")) and ":" not in name]
    return [fold(name) for name in found if "://" not in name]


def drives_ci(path: str, called: set[str], includes: list[str]) -> bool:
    """Whether the file is one CI reads: a pattern in the data file, a called action, or a locally included GitLab file."""
    if ANYWHERE.search(path) or any(pattern.match(path) for pattern in ROOTED):
        return True
    folded = fold(path)
    return folded in called or any(fnmatch.fnmatchcase(folded, pattern) for pattern in includes)


def judged(writes: dict, root: str) -> list[str]:
    """The written paths that drive CI; git is read only for a path no pattern settles."""
    plain = [path for path in writes if drives_ci(path, set(), [])]
    rest = [path for path in writes if path not in plain]
    if not rest:
        return sorted(plain)
    called, includes = called_actions(root, writes), gitlab_includes(root, writes)
    return sorted(plain + [path for path in rest if drives_ci(path, called, includes)])


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        event, writes = payload.get("event"), payload.get("writes", {})
        writes = {str(path): text for path, text in writes.items()}
        if event not in JUDGED:
            return 0
        paths = judged(writes, str(payload.get("repo_root") or "."))
    except (ValueError, AttributeError, TypeError):
        print("protect-ci-workflows: stdin is not the gate JSON", file=sys.stderr)
        return UNREADABLE
    if not paths:
        return 0
    for path in paths:
        print(f"{printable(path)}: CI, hook or bot configuration", file=sys.stderr)
    print(MESSAGE, file=sys.stderr)
    return ASK


if __name__ == "__main__":
    sys.exit(main())
