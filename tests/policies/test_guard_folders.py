"""task-scope started below the root: relative paths are read from every folder a line could mean."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from policies import guardkit
from policies import task_scope_cases as tc

BLOCK, OK = 1, 0
SCOPE = guardkit.load_guard("task-scope", "task-scope")


@pytest.fixture(scope="module")
def places(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """A project with a committed scope, one subfolder inside it and one outside, and a folder beside it."""
    base = tmp_path_factory.mktemp("folders").resolve()
    root = tc.build(base, {})
    (base / "elsewhere").mkdir()
    (root / "tests" / "auth").mkdir(parents=True)
    return {
        "root": root,
        "sub": root / "src" / "billing",
        "auth": root / "src" / "auth",
        "elsewhere": base / "elsewhere",
    }


def judged(places: dict[str, Path], at: str, command: str, monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.chdir(places[at])
    spelled = command
    for name, path in places.items():
        spelled = spelled.replace("{" + name + "}", path.as_posix())
    monkeypatch.setenv("CHOCK_RAW_COMMAND", spelled)
    return SCOPE.run([])


#: Rows from the review of the first attempt: each got past a guard that tried to follow the shell.
REVIEW: list[tuple[str, str]] = [
    ("root", "git -C src/auth log > README.txt"),
    ("sub", "cd ../auth x; rm pay.py"),
    ("sub", "env cd ../auth; rm pay.py"),
    ("sub", "{ cd ../auth; } | cat; rm pay.py"),
    ("sub", "bash -c 'cd ../auth'; rm pay.py"),
    ("auth", 'cd "$X" && rm guide.md'),
    ("auth", "cd - ; rm guide.md"),
    ("auth", "pushd /tmp; pushd ..; pushd; rm guide.md"),
    ("auth", "for i in 1 2; do rm guide.md; cd ../..; done"),
    ("root", " ".join(f"true || cd d{n};" for n in range(40)) + " rm docs/guide.md"),
]


@pytest.mark.parametrize(("at", "command"), REVIEW)
def test_rows_from_review_are_refused(
    at: str, command: str, places: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert judged(places, at, command, monkeypatch) == BLOCK, command


def test_a_line_naming_very_many_folders_is_refused_quickly(
    places: dict[str, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    line = " ".join(f"true || cd d{n};" for n in range(40))
    began = time.monotonic()
    assert judged(places, "root", line, monkeypatch) == BLOCK
    assert time.monotonic() - began < 1
    assert "more than 16 folders" in capsys.readouterr().err


#: What the root refuses is refused from every folder, however the line moves.
NEVER_LAXER: list[str] = [
    "cd {root} && true & rm docs/guide.md",
    "cd {root}; rm docs/guide.md",
    "true && cd {root}/src/auth; rm docs/guide.md",
    "cd {root}/src/auth || rm docs/guide.md",
    "(cd {root}/src/auth); rm docs/guide.md",
    "CD {root}/src/auth; rm docs/guide.md",
    "c'd' {root}/src/auth; rm docs/guide.md",
    "c\\d {root}/src/auth; rm docs/guide.md",
    "Set-Location {root}/src/auth; rm docs/guide.md",
    "eval 'cd {root}/src/auth'; rm docs/guide.md",
    ". ./env.sh; rm docs/guide.md",
    "python3 -c 'print(1)'; rm docs/guide.md",
    "env -C {root}/src/auth true; rm docs/guide.md",
    "env --chdir={root}/src/auth true; rm docs/guide.md",
    "make -Csrc/auth; rm docs/guide.md",
    "rm docs/guide.md && cd {root}/src/auth",
    "git -C {root}/src/auth rm docs/guide.md",
]


@pytest.mark.parametrize("at", ["root", "sub", "auth"])
@pytest.mark.parametrize("command", NEVER_LAXER)
def test_no_folder_change_makes_the_guard_laxer_than_at_the_root(
    at: str, command: str, places: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert judged(places, at, command, monkeypatch) == BLOCK, command


ROWS: list[tuple[str, str, int]] = [
    # the one form read from its folder alone
    ("root", "cd src/auth && rm login.py", OK),
    ("root", "cd {root}/src/auth && rm login.py", OK),
    ("root", "cd 'src/auth' && rm login.py", OK),
    ("root", "cd src/auth && rm login.py || true", OK),
    ("root", "cd src/auth && rm login.py 2>&1", OK),
    ("root", "cd tests && sed -i 's/a\\.b//' auth/t.py", OK),
    ("sub", "cd {root} && rm src/auth/old.py", OK),
    ("sub", "cd ../auth && rm old.py", OK),
    ("sub", "cd {elsewhere} && rm a.py", OK),
    ("sub", "cd {root} && rm docs/guide.md", BLOCK),
    ("auth", "cd {root} && rm docs/guide.md", BLOCK),
    ("auth", "cd ../.. && echo x > README.txt", BLOCK),
    ("auth", "cd {root} && rm src/auth/old.py", OK),
    ("root", "cd src/billing && rm pay.py", BLOCK),
    ("sub", "cd ../.. && rm ../x", BLOCK),
    ("sub", "cd {elsewhere} && rm ../repo/docs/guide.md", BLOCK),
    ("root", "cd src/missing && rm login.py", BLOCK),
    ("root", "cd ~nobody && rm login.py", BLOCK),
    ("root", "cd src/auth && cd .. && rm login.py", BLOCK),
    ("root", "cd src/auth && rm login.py & rm x", BLOCK),
    ("root", "cd src/auth extra && rm login.py", BLOCK),
    # no word can change folder: read from the start folder, as before
    ("auth", "rm old.py", OK),
    ("sub", "rm pay.py", BLOCK),
    ("sub", "rm ../auth/old.py", OK),
    ("sub", "rm -r ../..", BLOCK),
    ("sub", "bash script.sh; rm ../auth/old.py", OK),
    # otherwise every folder counts, so work in scope from only one of them is refused
    ("auth", "git -C {root} rm docs/guide.md", BLOCK),
    ("auth", "pushd {root}/docs && rm guide.md", BLOCK),
    ("root", "echo x > src/auth/n.py; cd docs", BLOCK),
    ("root", "echo x > {root}/src/auth/n.py; cd docs", OK),
    ("root", "grep -C 3 x README.txt", OK),
    ("root", "git -C src/auth rm old.py", BLOCK),
]


@pytest.mark.parametrize(("at", "command", "code"), ROWS)
def test_task_scope_reads_relative_paths_from_every_folder_a_line_could_mean(
    at: str, command: str, code: int, places: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert judged(places, at, command, monkeypatch) == code, command
