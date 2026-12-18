"""lock-approved-paths: the script gate over a staged change, a CI range and an agent's writes, on real repositories."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from policies import scriptkit

NAME = "lock-approved-paths-gate.py"
LIST = ".chock/approved-paths"
APPROVED = "# approved acceptance tests\ntests/acceptance/\nspec/login.feature\nsrc/**/frozen_*.py\n"
CI_ENV = {"GITHUB_BASE_REF": "main", "PATH": scriptkit.os_path()}


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    files = {
        LIST: APPROVED,
        "tests/acceptance/test_login.py": "def test_login():\n    assert login()\n",
        "spec/login.feature": "Feature: login\n",
        "src/a/frozen_rules.py": "RULES = 1\n",
        "tests/unit/test_free.py": "def test_x():\n    assert 1 + 1 == 2\n",
        "src/app.py": "x = 1\n",
    }
    made = scriptkit.init_repo(tmp_path / "r", files)
    scriptkit.git(made, "update-ref", "refs/remotes/origin/main", "HEAD")
    return made


def run(repo: Path, event: str, writes: dict[str, str] | None = None, env: dict[str, str] | None = None):
    payload = json.dumps({"event": event, "repo_root": str(repo), "writes": writes or {}})
    proc = scriptkit.run_script_full("lock-approved-paths", NAME, repo, payload, env)
    return proc.returncode, proc.stderr


def stage(repo: Path, files: dict[str, str | None]) -> None:
    for rel, content in files.items():
        if content is None:
            scriptkit.git(repo, "rm", "-q", rel)
        else:
            scriptkit.write(repo, {rel: content})
    scriptkit.git(repo, "add", "-A")


def commit(repo: Path) -> None:
    scriptkit.git(repo, "commit", "-q", "-m", "change")


@pytest.mark.parametrize("event", ["commit", "agent-commit"])
@pytest.mark.parametrize("path", ["tests/acceptance/test_login.py", "spec/login.feature", "src/a/frozen_rules.py"])
def test_an_edit_of_an_approved_path_is_refused_at_commit(repo: Path, event: str, path: str) -> None:
    stage(repo, {path: "changed\n"})
    code, err = run(repo, event)
    assert code == 1 and path in err and "edited" in err


def test_a_delete_and_a_rename_of_an_approved_path_are_refused(repo: Path) -> None:
    stage(repo, {"spec/login.feature": None})
    code, err = run(repo, "commit")
    assert code == 1 and "spec/login.feature" in err
    scriptkit.git(repo, "mv", "tests/acceptance/test_login.py", "tests/unit/test_login.py")
    code, err = run(repo, "commit")
    assert code == 1 and "tests/acceptance/test_login.py" in err and "deleted or renamed" in err


def test_a_new_test_an_unlisted_edit_and_no_change_are_silent(repo: Path) -> None:
    assert run(repo, "commit") == (0, "")
    stage(repo, {"tests/acceptance/test_new.py": "def test_new():\n    assert 1\n", "src/app.py": "x = 2\n"})
    assert run(repo, "commit") == (0, "")
    assert run(repo, "tool_use", {"tests/acceptance/test_brand_new.py": "x\n", "src/app.py": "y\n"}) == (0, "")


def test_without_a_list_nothing_is_locked(tmp_path: Path) -> None:
    repo = scriptkit.init_repo(tmp_path / "r", {"tests/acceptance/t.py": "a\n"})
    stage(repo, {"tests/acceptance/t.py": "b\n"})
    assert run(repo, "commit") == (0, "")


def test_the_list_that_counts_is_the_one_in_head_not_the_staged_copy(repo: Path) -> None:
    stage(repo, {LIST: "# emptied\n", "spec/login.feature": "Feature: other\n"})
    code, err = run(repo, "commit")
    assert code == 1 and "spec/login.feature" in err


def test_a_persons_commit_that_updates_the_list_is_silent_and_takes_effect_afterwards(repo: Path) -> None:
    stage(repo, {LIST: APPROVED + "src/app.py\n"})
    assert run(repo, "commit") == (0, "")
    commit(repo)
    stage(repo, {"src/app.py": "x = 3\n"})
    assert run(repo, "commit")[0] == 1


def test_an_agents_change_to_the_list_is_refused_but_a_persons_is_not(repo: Path) -> None:
    stage(repo, {LIST: "# emptied\n"})
    assert run(repo, "commit") == (0, "")
    code, err = run(repo, "agent-commit")
    assert code == 1 and LIST in err
    assert run(repo, "tool_use", {LIST: "# emptied\n"})[0] == 1


def test_a_write_to_an_approved_file_is_refused_and_a_new_one_is_not(repo: Path) -> None:
    code, err = run(repo, "tool_use", {"tests/acceptance/test_login.py": "def test_login():\n    pass\n"})
    assert code == 1 and "test_login.py" in err
    assert run(repo, "tool_use", {str(repo / "spec/login.feature"): "Feature: x\n"})[0] == 1
    assert run(repo, "tool_use", {"/elsewhere/spec/login.feature": "x\n"}) == (0, "")


def test_ci_judges_the_range_against_the_list_on_the_base(repo: Path) -> None:
    stage(repo, {"tests/acceptance/test_login.py": "def test_login():\n    pass\n"})
    commit(repo)
    code, err = run(repo, "ci", env=CI_ENV)
    assert code == 1 and "test_login.py" in err


def test_ci_does_not_let_the_candidate_unlock_a_path_by_editing_the_list(repo: Path) -> None:
    stage(repo, {LIST: "# nothing approved\n"})
    commit(repo)
    stage(repo, {"spec/login.feature": "Feature: weakened\n"})
    commit(repo)
    code, err = run(repo, "ci", env=CI_ENV)
    assert code == 1 and "spec/login.feature" in err


def test_ci_is_silent_for_new_tests_unlisted_edits_and_a_list_update(repo: Path) -> None:
    stage(repo, {"tests/acceptance/test_new.py": "def test_new():\n    assert 1\n", "src/app.py": "x = 9\n"})
    commit(repo)
    assert run(repo, "ci", env=CI_ENV) == (0, "")
    stage(repo, {LIST: APPROVED + "src/app.py\n"})
    commit(repo)
    assert run(repo, "ci", env=CI_ENV) == (0, "")


def test_ci_without_a_named_base_judges_the_tip_commit_against_its_parent(repo: Path) -> None:
    env = {"PATH": scriptkit.os_path()}
    assert run(repo, "ci", env=env) == (0, "")  # the root commit changes nothing
    stage(repo, {"spec/login.feature": None})
    commit(repo)
    assert run(repo, "ci", env=env)[0] == 1


@pytest.mark.parametrize("name", ["gone", "--output=x", "a b"])
def test_ci_refuses_a_base_it_cannot_resolve(repo: Path, name: str) -> None:
    code, err = run(repo, "ci", env={"GITHUB_BASE_REF": name, "PATH": scriptkit.os_path()})
    assert code == 2 and "does not resolve" in err


def test_unreadable_input_and_an_unknown_event_are_refused_not_allowed(repo: Path) -> None:
    assert scriptkit.run_script("lock-approved-paths", NAME, repo, "not json")[0] == 2
    assert run(repo, "pre-push")[0] == 2


def test_a_long_report_is_cut_with_a_count(tmp_path: Path) -> None:
    files = {LIST: "t/\n", **{f"t/f{i}.txt": "a\n" for i in range(15)}}
    repo = scriptkit.init_repo(tmp_path / "r", files)
    stage(repo, {f"t/f{i}.txt": "b\n" for i in range(15)})
    code, err = run(repo, "commit")
    assert code == 1 and "and 3 more" in err
