"""task-scope and block-no-verify started in a subfolder or a nested repository, not only at the project's root."""

from __future__ import annotations

from pathlib import Path

import pytest
from policies import guardkit, scriptkit
from policies import task_scope_cases as tc

BLOCK, ASK, OK = 1, 3, 0
SCOPE = guardkit.load_guard("task-scope", "task-scope")
NO_VERIFY = guardkit.load_guard("block-no-verify")


@pytest.fixture(scope="module")
def places(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """A project with a committed scope, a subfolder, a repository nested in it, a linked worktree and a stranger."""
    base = tmp_path_factory.mktemp("folders").resolve()
    root = tc.build(base, {})
    nested = scriptkit.init_repo(root / "nested", {"lib.py": "n = 1\n"})
    other = scriptkit.init_repo(base / "other", {"a.py": "a = 1\n"})
    scriptkit.git(root, "worktree", "add", "-q", str(base / "linked"), "-b", "linked")
    return {
        "root": root,
        "sub": root / "src" / "billing",
        "auth": root / "src" / "auth",
        "nested": nested,
        "other": other,
        "linked": base / "linked",
    }


def judged(guard: object, places: dict[str, Path], at: str, command: str, monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.chdir(places[at])
    monkeypatch.setenv("CHOCK_RAW_COMMAND", command.format(**{k: v.as_posix() for k, v in places.items()}))
    return guard.run([])


TASK_SCOPE: list[tuple[str, str, int]] = [
    # the cd is followed before a path is resolved
    ("root", "cd src/auth && rm login.py", OK),
    ("root", "cd {root}/src/auth && rm login.py", OK),
    ("root", "cd src/billing && rm pay.py", BLOCK),
    ("root", "cd docs; rm guide.md", BLOCK),
    ("root", "cd {other} && rm a.py", OK),
    ("root", "git -C src/auth rm old.py", OK),
    ("root", "git -C {root}/docs rm guide.md", BLOCK),
    ("root", "echo x > docs/guide.md", BLOCK),
    ("root", "echo x > {root}/src/auth/n.py", OK),
    ("sub", "cd {root} && rm docs/guide.md", BLOCK),
    ("sub", "cd ../.. && rm docs/guide.md", BLOCK),
    ("sub", "cd {root} && rm src/auth/old.py", OK),
    ("sub", "cd ../auth && rm old.py", OK),
    ("sub", "cd {root}; echo x > README.txt", BLOCK),
    ("sub", "git -C {root} rm docs/guide.md", BLOCK),
    ("sub", "git -C ../.. rm docs/guide.md", BLOCK),
    ("sub", "git -C {root} rm src/auth/old.py", OK),
    ("sub", "git -C {root} -C src/auth rm old.py", OK),
    ("sub", "pushd {root} && rm docs/guide.md", BLOCK),
    ("sub", "pushd ../auth && popd && rm pay.py", BLOCK),
    ("sub", "cd -- ../auth && rm old.py", OK),
    ("sub", "rm pay.py", BLOCK),
    ("sub", "rm ../auth/old.py", OK),
    ("nested", "cd {root} && rm docs/guide.md", BLOCK),
    ("nested", "cd .. && rm docs/guide.md", BLOCK),
    ("nested", "cd {root} && rm src/auth/old.py", OK),
    ("nested", "rm {root}/docs/guide.md", BLOCK),
    ("nested", "rm ../docs/guide.md", BLOCK),
    ("nested", "git -C {root} rm docs/guide.md", BLOCK),
    ("nested", "rm lib.py", BLOCK),
    ("nested", "rm ../src/auth/old.py", OK),
    ("linked", "rm docs/guide.md", BLOCK),
    ("linked", "rm src/auth/old.py", OK),
    # the shell may not have moved, or the target cannot be known: the folder before still counts
    ("sub", 'cd "$ROOT" && rm pay.py', BLOCK),
    ("sub", "cd - && rm pay.py", BLOCK),
    ("sub", "popd; rm pay.py", BLOCK),
    ("sub", "(cd ../auth); rm pay.py", BLOCK),
    ("sub", "(cd {root} && rm docs/guide.md)", BLOCK),
    ("sub", "cd ../auth | rm pay.py", BLOCK),
    ("sub", "cd ../auth || rm pay.py", BLOCK),
    ("sub", "cd ../auth & rm pay.py", BLOCK),
    ("sub", "false && cd ../auth; rm pay.py", BLOCK),
    ("sub", "cd ../missing; rm pay.py", BLOCK),
    ("sub", "bash -c 'cd ../auth'; rm pay.py", BLOCK),
    ("sub", "if false; then cd ../auth; fi; rm pay.py", BLOCK),
    ("sub", 'cd ../auth && cd "$X" && rm pay.py', BLOCK),
    ("sub", "cd ../auth 2>&1 && rm old.py", OK),
    ("sub", "cd ../auth\nrm old.py", OK),
    ("root", 'cd "$ROOT" && rm src/auth/old.py', OK),
    ("sub", "rm -r ../..", BLOCK),
    # from a folder inside the scope, where a path wrongly prefixed with it would look allowed
    ("auth", "cd {root} && rm docs/guide.md", BLOCK),
    ("auth", "cd ../.. && echo x > README.txt", BLOCK),
    ("auth", "git -C {root} rm docs/guide.md", BLOCK),
    ("auth", "git -C ../.. rm docs/guide.md", BLOCK),
    ("auth", "pushd {root}/docs && rm guide.md", BLOCK),
    ("auth", "cd {root} && rm src/auth/old.py", OK),
    ("auth", "rm old.py", OK),
    ("root", "(cd docs && ls); rm src/auth/old.py", OK),
    ("root", "(cd src/auth && rm login.py); ls", OK),
    ("root", "(cd docs && rm guide.md); ls", BLOCK),
    ("root", "(cd src/auth) && rm login.py", BLOCK),
    ("root", "echo $(date) && rm docs/guide.md", BLOCK),
    ("root", "case $x in a) rm docs/guide.md;; esac", BLOCK),
    ("root", "mkdir -p src/auth/new && cd src/auth/new && echo x > n.py", OK),
    ("root", "cd src/auth || exit 1; rm login.py", OK),
    ("sub", "cd \\\n../auth && rm old.py", OK),
]


@pytest.mark.parametrize(("at", "command", "code"), TASK_SCOPE)
def test_task_scope_follows_cd_before_it_resolves_a_path(
    at: str, command: str, code: int, places: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert judged(SCOPE, places, at, command, monkeypatch) == code, command


REPOSITORY: list[tuple[str, str, int]] = [
    *[
        (at, command, OK)
        for at in ("root", "sub", "nested", "linked")
        for command in (
            "git --git-dir={root}/.git commit -m x",
            "git --git-dir {root}/.git push",
            "GIT_DIR={root}/.git git commit -m x",
            "export GIT_DIR={root}/.git; git push",
        )
    ],
    *[
        (at, command, ASK)
        for at in ("root", "sub", "nested")
        for command in ("git --git-dir={other}/.git commit -m x", "GIT_DIR={other}/.git git commit -m x")
    ],
    ("root", "git --git-dir=.git commit -m x", OK),
    ("root", "git --git-dir={nested}/.git commit -m x", ASK),
    ("root", "git --git-dir=nested/.git commit -m x", ASK),
    ("sub", "git --git-dir=../../.git commit -m x", OK),
    ("sub", "git -C ../.. --git-dir=.git commit -m x", OK),
    ("sub", "git -C ../auth --git-dir=../../.git commit -m x", OK),
    ("sub", "git --git-dir={nested}/.git commit -m x", ASK),
    ("sub", "git --git-dir=../../nested/.git commit -m x", ASK),
    ("nested", "git --git-dir=../.git commit -m x", OK),
    ("nested", "git --git-dir={nested}/.git commit -m x", OK),
    # a path the guard cannot pin down still asks
    ("sub", "git --git-dir=$X/../../.git commit -m x", ASK),
    ("sub", "git --git-dir={root}/missing/../.git commit -m x", ASK),
    ("sub", "cd {other} && git --git-dir=../../.git commit -m x", ASK),
    ("sub", "git -C {other} --git-dir=../../.git commit -m x", ASK),
    ("sub", "git -C $X --git-dir=../../.git commit -m x", ASK),
    ("sub", "cd {other} && git --git-dir={root}/.git commit -m x", OK),
    ("other", "git --git-dir={root}/.git commit -m x", ASK),
]


@pytest.mark.parametrize(("at", "command", "code"), REPOSITORY)
def test_block_no_verify_compares_repositories_not_folders(
    at: str, command: str, code: int, places: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert judged(NO_VERIFY, places, at, command, monkeypatch) == code, command
