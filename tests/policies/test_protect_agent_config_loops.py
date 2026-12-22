"""protect-agent-config 0.7.9: a loop is read only in two exact shapes; each way around them is refused."""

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
OPEN = [
    'git ls-files docs | while read f; do cat "$f"; done; git ls-files docs | while read f; do rm "$f"; done',
    'git ls-files docs | while read -r f; do cat "$f"; git restore "$f"; done',
    'git ls-files -- docs src | while IFS= read -r f; do rm "${f}"; done',
    'for f in build/*.o; do rm "$f"; done',
    'for f in a.log b.log; do\n  echo "$f"\n  rm -f "$f"\ndone\nfor f in *.tmp; do rm "$f"; done',
]
NOW_REFUSED_ON_PURPOSE = [
    'git diff --name-only -- docs | while read f; do git checkout HEAD -- "$f"; done',
    'git ls-files --exclude-standard -o docs | while read f; do rm "$f"; done',
    'cd src && for f in *.log; do rm "$f"; done',
    'for f in *.log; do rm "$f"; done && echo ok',
    "\n".join(['for f in a.log; do rm "$f"; done'] * 9),
]


def test_a_glob_that_matches_a_protected_file_is_not_read() -> None:
    assert GUARD.check('for f in extra/docs/A*; do cp "$f" /tmp/x; rm "$f"; done') is not None


def test_a_pipeline_too_long_to_read_in_time_is_refused() -> None:
    assert GUARD.check("cat /tmp/x | " * 401 + "xargs echo") == GUARD.REASON


def _git(folder: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(folder), *args], check=True, capture_output=True)  # noqa: S607 -- git from PATH


@pytest.fixture(autouse=True)
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    _git(tmp_path, "init", "-q")
    for name in ("docs/guide.md", "src/a.py", "build/a.o", "conf/.mcp.json", "conf/a.txt", "extra/docs/AGENTS.md"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x")
    _git(tmp_path, "add", "-A")
    (tmp_path / "conf" / ".mcp.json").unlink()  # tracked, protected and absent from disk
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHOCK_HOOK_CWD", raising=False)
    return tmp_path


@pytest.mark.parametrize("raw", [*SPLIT_WORDS, *SCRIPT_AGAIN, *OTHER_INPUT, *NOT_ON_DISK, *ASK_LEVEL])
def test_a_way_around_the_loop_shapes_is_refused(raw: str) -> None:
    assert GUARD.check(raw) == GUARD.REASON, raw


@pytest.mark.parametrize("raw", OPEN)
def test_the_exact_loop_shapes_pass(raw: str) -> None:
    assert GUARD.check(raw) is None, raw


@pytest.mark.parametrize("raw", NOW_REFUSED_ON_PURPOSE)
def test_a_shape_outside_the_two_is_refused_as_before(raw: str) -> None:
    assert GUARD.check(raw) is not None, raw


def test_a_tracked_link_in_a_listed_folder_is_not_clean(repo: Path) -> None:
    (repo / "docs" / "link").symlink_to(repo / "src" / "a.py")
    _git(repo, "add", "-A")
    assert GUARD.check('git ls-files docs | while read f; do cp /tmp/x "$f"; done') == GUARD.REASON


def test_a_folder_git_cannot_list_is_not_clean(repo: Path) -> None:
    (repo / ".git" / "index").write_bytes(b"not an index")
    assert GUARD.check(f'{LIST} rm "$f"; done') == GUARD.REASON


def _timed(raw: str) -> float:
    start = time.process_time()
    assert GUARD.check(raw) is not None
    return time.process_time() - start


def test_many_listing_loops_over_a_large_folder_end_quickly_in_a_refusal(repo: Path) -> None:
    for number in range(15000):
        (repo / "docs" / f"{number}.md").write_text("")
    assert _timed("\n".join([f'{LIST} rm "$f"; done'] * 100)) < 5


def test_a_long_replacement_for_xargs_ends_quickly_in_a_refusal() -> None:
    assert _timed("git ls-files | xargs -I a echo " + "a" * 20000) < 5
