"""protect-agent-config 0.7.9: a `for` loop is judged, by its text alone, as the commands it stands for."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest
from policies import guardkit

GUARD = guardkit.load_guard("protect-agent-config")

LIST = "git ls-files docs | while read f; do"
SPLIT_WORDS = [
    "for f in '-rf .claude'; do rm $f; done",
    "for f in '-f AGENTS.md'; do rm $f; done",
    "for f in '/tmp/x .mcp.json'; do cp $f; done",
    "for f in '-t .claude /tmp/x'; do cp $f; done",
    'for f in -rf; do rm "$f" build; done',
    'for f in .*; do rm "$f"; done',
    'for f in build/../.*; do rm "$f"; done',
    "IFS=:; for f in a.log:.mcp.json; do rm $f; done",
    "for f in a.log; do rm $f; done",
    'for f in a.log; do rm ".claude/$f"; done',
]
SCRIPT_AGAIN = [
    "export f=.mcp.json; for f in a.log; do bash -c 'rm \"$f\"'; done",
    "for f in a.log; do f=.mcp.json sh -c 'rm \"$f\"'; done",
    "f=.mcp.json; for g in a.log; do eval 'rm \"$f\"'; done",
    "for f in a.log; do sh -c 'read f < /tmp/l; rm \"$f\"'; done",
    "for f in a.log; do bash -c 'f=.mcp.json; rm \"$f\"'; done",
    "for f in a.log; do eval 'f=.mcp.json'; rm \"$f\"; done",
]
OTHER_INPUT = [
    f'( {LIST} rm "$f"; done ) <<< .mcp.json',
    'git ls-files docs | { while read f; do rm "$f"; done; } <<< .mcp.json',
    'git ls-files docs | (while read f; do rm "$f"; done < /tmp/l)',
    f'{LIST} rm "$f"; done < <(echo .mcp.json)',
    f'{LIST} exec < /tmp/l; read f; rm "$f"; done',
    f'exec < /tmp/l; {LIST} rm "$f"; done',
    'exec < /tmp/l; while read f; do rm "$f"; done',
    f'{{ {LIST} rm "$f"; done; }} < /tmp/l',
]
NOT_ON_DISK = [
    'git ls-files -d conf | while read f; do git restore "$f"; done',
    'git ls-files conf | while read f; do git checkout HEAD~1 -- "$f"; done',
    'git diff --cached --name-only -- conf | while read f; do git restore "$f"; done',
    'git ls-files conf | while read f; do git restore "$f"; done',
]
ASK_LEVEL = [
    'git ls-files extra | while read f; do mv "$f" .; done',
    'for f in extra/docs/*; do mv "$f" .; done',
    'for f in extra/docs/*.md; do mv "$f" .; done',
]
DEEP_GLOB = "for f in " + "*/" * 2000 + 'x; do rm "$f"; done'
ABSOLUTE_GLOB = 'for f in /*/*/*/*/*/*/*/*/*; do rm "$f"; done'
CANNOT_BE_READ_IN_TIME = [
    DEEP_GLOB,
    DEEP_GLOB + "; rm -rf .claude",
    ABSOLUTE_GLOB,
    "for f in " + " ".join(["/*/*/*/*"] * 30) + '; do rm "$f"; done',
]
LAST_ARGUMENT = [
    'for _ in a.log; do ls .mcp.json; rm "$_"; done',
    'for f in a.log; do ls .mcp.json; rm "$_"; done',
    'for f in a.log; do rm "$!"; done',
    'for f in a.log; do rm "$-"; done',
    "for f in a.log; do ls .mcp.json; rm $_; done",
    'git ls-files docs | while read _; do ls .mcp.json; rm "$_"; done',
]
LISTED_NAME_KEPT = [
    'for f in docs/*; do cp "$f" .vscode/; done',
    'for f in docs/*; do cp "$f" .github/; done',
    'for f in docs/*; do cp "$f" .git/; done',
    f'{LIST} cp "$f" .vscode/; done',
    f'{LIST} cp "$f" .github/; done',
    f'{LIST} cp "$f" .git/; done',
]
TWO_LOOPS = [
    'git ls-files src | while read f; do mv "$f" docs/; done; git ls-files docs | while read f; do mv "$f" .; done',
    'for f in conf/a.txt; do cp "$f" docs/AGENTS.md; done; for f in docs/*; do mv "$f" .; done',
]
OPEN = [
    'for f in *.log; do rm "$f"; done',
    'for f in build/a.o build/b.o; do rm "${f}"; done',
    'for f in docs/guide.md src/a.py; do git restore "$f"; done',
    'for f in a.log b.log; do\n  echo "$f"\n  rm -f "$f"\ndone\nfor f in *.tmp; do rm "$f"; done',
    "find . -type d -empty | xargs rmdir",
    "find . -depth -type d -empty -print0 | xargs -0 rmdir",
]
RMDIR_REFUSED = [
    "find .claude -type d -empty | xargs rmdir",
    "find . -type d -empty -o -name '*' | xargs rmdir",
    "find . -empty | xargs rm",
    "echo .claude | xargs rmdir",
]
KNOWN_WRONG_REFUSALS = [
    'git ls-files docs | while read f; do git restore "$f"; done',
    'git ls-files -- docs | while read -r f; do git restore "$f"; done',
    'git ls-files docs | while IFS= read -r f; do git restore -- "${f}"; done',
    'git diff --name-only -- docs | while read f; do git checkout HEAD -- "$f"; done',
    'for f in *.log; do rm "$f"; done && echo ok',
    'cd src && for f in *.log; do rm "$f"; done',
    "\n".join(['for f in a.log; do rm "$f"; done'] * 9),
]


def _git(folder: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(folder), *args], check=True, capture_output=True)  # noqa: S607 -- git from PATH


@pytest.fixture(autouse=True)
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    _git(tmp_path, "init", "-q")
    for name in ("docs/guide.md", "src/a.py", "build/a.o", "conf/.mcp.json", "conf/a.txt", "extra/docs/AGENTS.md"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x")
    _git(tmp_path, "add", "-A")
    (tmp_path / "conf" / ".mcp.json").unlink()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHOCK_HOOK_CWD", raising=False)
    return tmp_path


@pytest.mark.parametrize(
    "raw",
    [
        *SPLIT_WORDS,
        *SCRIPT_AGAIN,
        *OTHER_INPUT,
        *NOT_ON_DISK,
        *ASK_LEVEL,
        *CANNOT_BE_READ_IN_TIME,
        *LAST_ARGUMENT,
        *LISTED_NAME_KEPT,
        *TWO_LOOPS,
        *RMDIR_REFUSED,
    ],
)
def test_a_way_around_the_loop_reading_is_refused(raw: str) -> None:
    assert GUARD.check(raw) == GUARD.REASON, raw


@pytest.mark.parametrize("raw", OPEN)
def test_everyday_loops_pass(raw: str) -> None:
    assert GUARD.check(raw) is None, raw


@pytest.mark.parametrize("raw", KNOWN_WRONG_REFUSALS)
def test_a_shape_that_is_not_read_is_refused_as_before(raw: str) -> None:
    assert GUARD.check(raw) == GUARD.REASON, raw


@pytest.mark.parametrize("raw", ['for f in A*; do rm "$f"; done', 'git ls-files . | while read f; do rm "$f"; done'])
def test_a_loop_run_from_a_folder_with_a_capital_is_refused(
    repo: Path, monkeypatch: pytest.MonkeyPatch, raw: str
) -> None:
    (repo / "Sub").mkdir()
    (repo / "Sub" / "AGENTS.md").write_text("x")
    monkeypatch.chdir(repo / "Sub")
    assert GUARD.check(raw) == GUARD.REASON


@pytest.mark.parametrize("raw", CANNOT_BE_READ_IN_TIME)
def test_a_glob_too_large_to_follow_ends_quickly(raw: str) -> None:
    start = time.monotonic()
    assert GUARD.check(raw) == GUARD.REASON
    assert time.monotonic() - start < 5


# Each is built here, and each must be judged as main judges it, within a second: a hook that runs out of time lets
# the command through. `main` is that verdict.
def _slow() -> dict[str, tuple[str, str | None]]:
    then = '; do rm "$f"; done'
    group = "; (cd .claude && rm settings.json)"
    return {
        "spaces before the word": ("for f in" + " " * 3000 + "a" + then + group, "REASON"),
        "spaces and no do": ("for f in" + " " * 3000 + "a" + group, "REASON"),
        "spaces in the word list": ("for f in a" + " " * 32000 + "b" + then, "REASON"),
        "newlines after do": ("for f in a; do" + "\n" * 2000 + 'rm "$f"; done', "REASON"),
        "newlines before done": ('for f in a; do rm "$f"' + "\n" * 2000 + "done", "REASON"),
        "a long body": ("for f in " + "a " * 32 + "; do echo " + "x " * 2000 + '"$f"; done; rm .mcp.json', "REASON"),
        "a long body that only reads": ("for f in " + "a " * 32 + "; do echo " + "x " * 2000 + '"$f"; done', None),
        "a body over the cap once unrolled": ("for f in " + "a " * 32 + "; do echo " + "x " * 200 + "; done", None),
    }


@pytest.mark.parametrize("shape", list(_slow()))
def test_a_line_built_to_be_slow_is_judged_as_main_judges_it_in_time(shape: str) -> None:
    """Long bodies are sized to stay clear of the bound under coverage while still over the line limit."""
    raw, main = _slow()[shape]
    start = time.process_time()
    assert GUARD.check(raw) == (None if main is None else GUARD.REASON)
    assert time.process_time() - start < 1


@pytest.mark.parametrize(
    "raw",
    [
        'for f in a.log;; do rm "$f"; done',
        'for f in a.log; do; rm "$f"; done',
        'for f in a.log\u00a0b; do rm "$f"; done',
        '; for f in a.log; do rm "$f"; done',
        'for f in a.log; do rm "$f"',
        "for f in a.log; done",
    ],
)
def test_a_line_that_is_not_exactly_the_loop_shape_is_not_read(raw: str) -> None:
    assert GUARD.refuses.__globals__["unrolled"](raw) is None


def test_a_fault_while_reading_a_loop_leaves_it_judged_as_written(monkeypatch: pytest.MonkeyPatch) -> None:
    def fault(_line: str) -> str:
        raise RecursionError

    monkeypatch.setitem(GUARD.refuses.__globals__, "unrolled", fault)
    assert GUARD.check('for f in *.log; do rm "$f"; done') == GUARD.REASON
    assert GUARD.check("rm notes.txt") is None


def test_a_long_replacement_for_xargs_ends_quickly_in_a_refusal() -> None:
    start = time.monotonic()
    assert GUARD.check("git ls-files | xargs -I a echo " + "a" * 20000) == GUARD.REASON
    assert time.monotonic() - start < 5


def test_a_pipeline_too_long_to_read_in_time_is_refused() -> None:
    assert GUARD.check("cat /tmp/x | " * 401 + "xargs echo") == GUARD.REASON
