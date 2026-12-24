"""The review fixes to the /tmp exception, the git reader and the database wipes, against both guards."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from policies import guard_cases_destructive_fix_review as review
from policies.scriptkit import write
from policies.test_destructive_fixes import ASK, BLOCK, FOLDERS, GUARDS, OK, POLICIES, check, repo, verdict

__all__ = ["repo"]


@pytest.mark.parametrize("command", review.FILLED_FIRST)
def test_a_folder_filled_earlier_on_the_line_is_not_scratch(repo, command, monkeypatch) -> None:
    check(repo, ".", command, BLOCK, monkeypatch)


@pytest.mark.parametrize("command", review.FIRST)
def test_a_removal_that_runs_first_still_passes(repo, command, monkeypatch) -> None:
    check(repo, ".", command, OK, monkeypatch)


@pytest.mark.parametrize("marker", [".git", "HEAD"])
@pytest.mark.parametrize("where", ["", "inner", "../.."])
def test_a_repository_at_above_or_below_the_target_is_not_scratch(tmp_path, marker, where, monkeypatch) -> None:
    """A clone, a worktree (`.git` is a file) or a bare repository."""
    target = tmp_path / "a" / "b" / "c"
    target.mkdir(parents=True)
    found = (target / where).resolve()
    found.mkdir(exist_ok=True)
    write(found, {marker: "x\n"})
    if marker == "HEAD":
        (found / "objects").mkdir()
    write(tmp_path, {"here/x": "x\n"})
    check(tmp_path, "here", f"rm -rf {target.as_posix()}", BLOCK, monkeypatch)


def test_a_folder_too_wide_to_look_through_is_not_scratch(tmp_path, monkeypatch) -> None:
    write(tmp_path, {f"wide/{n}": "" for n in range(1001)} | {"here/x": ""})
    check(tmp_path, "here", f"rm -rf {tmp_path.as_posix()}/wide", BLOCK, monkeypatch)


def test_a_folder_that_cannot_be_listed_is_not_scratch(tmp_path, monkeypatch) -> None:
    write(tmp_path, {"shut/a": "", "here/x": ""})

    def refuse(_path: Path) -> None:
        raise PermissionError

    monkeypatch.setattr(os, "scandir", refuse)
    check(tmp_path, "here", f"rm -rf {tmp_path.as_posix()}/shut", BLOCK, monkeypatch)


@pytest.mark.parametrize("held", ["a/repo/.git", "vendor/m/.git", "a/b/c/d/.git"])
def test_a_repository_deeper_down_is_found(tmp_path, held, monkeypatch) -> None:
    write(tmp_path, {f"top/{held}": "x\n", "here/x": ""})
    check(tmp_path, "here", f"rm -rf {tmp_path.as_posix()}/top", BLOCK, monkeypatch)


def test_the_entry_budget_is_one_for_the_line(tmp_path, monkeypatch) -> None:
    write(tmp_path, {f"{d}/{n}": "" for d in ("one", "two") for n in range(501)} | {"here/x": ""})
    one, two = (f"{tmp_path.as_posix()}/{d}" for d in ("one", "two"))
    check(tmp_path, "here", f"rm -rf {one}", OK, monkeypatch)
    check(tmp_path, "here", f"rm -rf {one} {two}", BLOCK, monkeypatch)


def test_a_link_inside_the_target_is_not_followed(tmp_path, monkeypatch) -> None:
    write(tmp_path, {"top/a": "", "other/repo/.git": "x\n", "here/x": ""})
    (tmp_path / "top" / "link").symlink_to(tmp_path / "other")
    check(tmp_path, "here", f"rm -rf {tmp_path.as_posix()}/top", OK, monkeypatch)


@pytest.mark.parametrize("below", ["", "/inner", "/.."])
def test_home_is_never_scratch(tmp_path, below, monkeypatch) -> None:
    write(tmp_path, {"top/home/inner/x": "", "here/x": ""})
    monkeypatch.setenv("HOME", str(tmp_path / "top" / "home"))
    target = os.path.normpath(f"{tmp_path}/top/home{below}")
    check(tmp_path, "here", f"rm -rf {target}", BLOCK, monkeypatch)


def test_more_than_fifty_operands_keep_the_old_verdict(repo, monkeypatch) -> None:
    some = review.operands(51)
    check(repo, ".", "rm -rf " + " ".join(some[:50]), OK, monkeypatch)
    check(repo, ".", "rm -rf " + " ".join(some), BLOCK, monkeypatch)


@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize(
    ("command", "want"), [(c, OK) for c in review.ONE_FILE] + [(c, ASK) for c in review.MANY_FILES]
)
def test_a_removal_asks_only_when_it_is_wide(repo, folder, command, want, monkeypatch) -> None:
    check(repo, folder, command.format(up="" if folder == "." else "../"), want, monkeypatch)


@pytest.mark.parametrize(
    ("command", "want"), [(c, OK) for c in review.TEST_DATABASE] + [(c, ASK) for c in review.NOT_A_TEST_DATABASE]
)
def test_a_test_database_is_not_asked_about(repo, command, want, monkeypatch) -> None:
    check(repo, ".", command, want, monkeypatch)


def test_git_variables_do_not_redirect_the_reader(repo, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "nowhere"))
    check(repo, ".", "truncate -s 0 notes.txt", ASK, monkeypatch)


def git_calls(policy: str, command: str, seconds: float) -> tuple[int, list[float]]:
    """The verdict and the timeout of each git call, with a git that takes `seconds` and reports nothing."""
    package = GUARDS[policy].chock_destructive
    calls: list[float] = []
    clock = [0.0]

    def run(argv, **kw):
        calls.append(kw["timeout"])
        clock[0] += seconds
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    unheld = package.uncopied.__globals__
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(unheld["subprocess"], "run", run)
        patch.setitem(unheld, "time", type("Clock", (), {"monotonic": staticmethod(lambda: clock[0])}))
        return verdict(policy, command), calls


@pytest.mark.parametrize("policy", POLICIES)
def test_one_line_has_one_time_budget_and_one_target_budget(policy, repo, monkeypatch) -> None:
    monkeypatch.chdir(repo)
    code, calls = git_calls(policy, "truncate -s 0 a b; truncate -s 0 c d", 2.0)
    assert (code, calls) == (OK, [5.0, 3.0, 1.0])
    code, calls = git_calls(policy, "shred " + " ".join(f"f{n}" for n in range(60)), 0.0)
    assert (code, len(calls)) == (OK, 50)


@pytest.mark.parametrize("policy", POLICIES)
def test_every_refusal_on_the_line_is_judged_before_git_is_asked(policy, repo, monkeypatch) -> None:
    monkeypatch.chdir(repo)
    assert git_calls(policy, "truncate -s 0 notes.txt; rm -rf /", 9.0) == (BLOCK, [])
