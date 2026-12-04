"""task-scope: the 30 violation and 30 correct-task cases, the glob language, the manifest claims and the guard's limits."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from policies import guardkit, scriptkit
from policies import task_scope_cases as tc

ts = guardkit.load_guard("task-scope", "taskscope")
MANIFEST = scriptkit.manifest("task-scope")


def ids(cases: list[dict]) -> list[str]:
    return [f"{i + 1:02d}-{c['event']}-{c['name']}" for i, c in enumerate(cases)]


@pytest.mark.parametrize("spec", tc.VIOLATIONS, ids=ids(tc.VIOLATIONS))
def test_a_violation_is_caught(tmp_path: Path, spec: dict) -> None:
    verdict, message = tc.replay(tmp_path, spec)
    assert verdict == spec["expect"], message
    assert message.strip(), "a refusal says why"


@pytest.mark.parametrize("spec", tc.CORRECT, ids=ids(tc.CORRECT))
def test_correct_work_is_not_refused(tmp_path: Path, spec: dict) -> None:
    verdict, message = tc.replay(tmp_path, spec)
    assert verdict == spec["expect"] == "allow", message


def test_the_suites_hold_thirty_cases_each() -> None:
    assert (len(tc.VIOLATIONS), len(tc.CORRECT)) == (30, 30)


GLOB_CASES = [
    ("src/*.py", "src/a.py", True),
    ("src/*.py", "src/sub/a.py", False),
    ("src/*", "src/sub/a.py", False),
    ("src/?.py", "src/a.py", True),
    ("src/?.py", "src/ab.py", False),
    ("src/**", "src/a/b/c.py", True),
    ("src/**", "src", True),
    ("src/**/x.py", "src/x.py", True),
    ("src/**/x.py", "src/a/b/x.py", True),
    ("**/x.py", "x.py", True),
    ("**/x.py", "a/b/x.py", True),
    ("src/", "src/a.py", True),
    ("src/", "src/a/b.py", True),
    ("src/", "src", False),
    ("./src/a.py", "src/a.py", True),
    ("/src/a.py", "src/a.py", True),
    ("src\\a.py", "src/a.py", True),
    ("src//a.py", "src/a.py", True),
    ("src/x/../a.py", "src/a.py", True),
    ("src/a.py", "Src/a.py", False),
    ("*.md", "docs/a.md", False),
    ("*.md", "a.md", True),
    ("*", ".hidden", True),
    ("src/a[1].py", "src/a1.py", False),
    ("src/a[1].py", "src/a[1].py", True),
    ("src/a**b.py", "src/axxb.py", True),
    ("src/a**b.py", "src/a/b.py", False),
]


@pytest.mark.parametrize(("glob", "path", "hit"), GLOB_CASES)
def test_the_glob_language(glob: str, path: str, hit: bool) -> None:
    parsed = ts.parse_glob(glob)
    assert parsed is not None
    assert (ts.matches([parsed], ts.normalise(path)) is not None) is hit


@pytest.mark.parametrize("glob", ["../x", "a/../../x", "", "   ", "# a comment", "/", "."])
def test_a_line_that_names_nothing_inside_the_repo_is_no_glob(glob: str) -> None:
    assert ts.parse_glob(glob) is None


@pytest.mark.parametrize(
    ("raw", "norm"),
    [
        ("./a/b", "a/b"),
        ("a\\b", "a/b"),
        ("a//b", "a/b"),
        ("a/./b/../c", "a/c"),
        ("../a", None),
        ("a/../..", None),
        (".", ""),
    ],
)
def test_paths_are_normalised(raw: str, norm: str | None) -> None:
    assert ts.normalise(raw) == norm


def test_a_case_only_difference_is_refused_and_says_so(tmp_path: Path) -> None:
    spec = {"name": "c", "event": tc.T, "expect": "refuse", "ops": [("write", "SRC/auth/x.py", "x\n")]}
    verdict, message = tc.replay(tmp_path, spec)
    assert verdict == "refuse"
    assert "letter case" in message
    assert "case-sensitive" in message


def test_an_empty_scope_says_it_is_empty(tmp_path: Path) -> None:
    spec = {"name": "e", "event": tc.T, "expect": "refuse", "ops": [("write", "src/a.py", "x\n")], "scope": "# none\n"}
    assert "empty" in tc.replay(tmp_path, spec)[1]


def test_the_refusal_names_the_three_ways_forward(tmp_path: Path) -> None:
    spec = {"name": "m", "event": tc.T, "expect": "refuse", "ops": [("write", "docs/guide.md", "x\n")]}
    message = tc.replay(tmp_path, spec)[1]
    assert "Revert" in message
    assert ".followups.md" in message
    assert "widen the scope" in message


def test_a_commit_ask_names_the_person_only_answer(tmp_path: Path) -> None:
    spec = {"name": "a", "event": tc.C, "expect": "ask", "ops": [("write", "docs/guide.md", "x\n")]}
    assert "CHOCK_ALLOW=task-scope" in tc.replay(tmp_path, spec)[1]


def test_the_refusal_is_the_same_every_time(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    tc.apply(repo, [("write", "docs/guide.md", "x\n")])
    first = tc.run_gate(repo, tc.T, tc.worktree_writes(repo))
    again = tc.run_gate(repo, tc.T, tc.worktree_writes(repo))
    assert first == again
    assert first[0] == 1


def test_the_scope_is_read_from_head_only(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    (repo / ".chock/task-scope").write_text("**\n", encoding="utf-8")
    code, _ = tc.run_gate(repo, tc.T, {"docs/guide.md": "x\n"})
    assert code == 1


def test_a_scope_in_head_that_is_not_a_regular_file_refuses(tmp_path: Path) -> None:
    repo = scriptkit.init_repo(tmp_path / "r", {"a.py": "a\n"})
    (repo / ".chock").mkdir()
    (repo / ".chock/task-scope").symlink_to("elsewhere")
    scriptkit.git(repo, "add", "-A")
    scriptkit.git(repo, "commit", "-q", "-m", "link")
    code, message = tc.run_gate(repo, tc.T, {"a.py": "b\n"})
    assert code == 1
    assert "not a regular file" in message


def test_a_repo_with_no_commit_allows_everything(tmp_path: Path) -> None:
    path = tmp_path / "fresh"
    path.mkdir()
    subprocess.run([scriptkit.GIT, "init", "-q"], cwd=path, check=True)
    assert tc.run_gate(path, tc.T, {"a.py": "a\n"})[0] == 0


def test_the_turns_end_sees_untracked_files_and_deletions(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    tc.apply(repo, [("write", "new.txt", "n\n"), ("delete", "docs/guide.md")])
    writes = tc.worktree_writes(repo)
    assert writes == {"new.txt": "n\n", "docs/guide.md": ""}
    assert tc.run_gate(repo, tc.T, writes)[0] == 1


def test_a_commit_ask_is_exit_three_and_never_one(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    tc.apply(repo, [("write", "docs/guide.md", "x\n")])
    scriptkit.git(repo, "add", "-A")
    assert tc.run_gate(repo, tc.C, {})[0] == 3
    assert tc.run_gate(repo, tc.A, {})[0] == 3


def test_the_guard_leaves_a_path_it_cannot_name_to_the_turns_end(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    assert tc.run_guard(repo, "rm docs/*.md")[0] == 0
    assert tc.run_guard(repo, "echo x > $TARGET")[0] == 0


def test_the_guard_does_not_treat_a_write_outside_the_repo_as_a_repo_change(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    assert tc.run_guard(repo, "echo x > /tmp/out.txt")[0] == 0
    assert tc.run_guard(repo, "grep -r x docs > /dev/null")[0] == 0


def test_the_guard_allows_everything_with_no_scope(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {"scope": None})
    assert tc.run_guard(repo, "rm docs/guide.md")[0] == 0


def test_block_no_verify_already_refuses_every_spelling_of_the_override() -> None:
    guard = scriptkit.script_path("block-no-verify", "block-no-verify.py")
    for command in (
        "CHOCK_ALLOW=task-scope git commit -m x",
        "env CHOCK_ALLOW=task-scope git commit -m x",
        "export CHOCK_ALLOW=task-scope; git commit -m x",
        "git commit -m x; CHOCK_ALLOW=task-scope git commit -m y",
    ):
        proc = subprocess.run(
            [sys.executable, str(guard)],
            env={"CHOCK_RAW_COMMAND": command, "PATH": "/usr/bin:/bin:/usr/local/bin"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1, command
        assert "CHOCK_ALLOW" in proc.stderr


def test_the_manifest_is_a_draft_with_the_gate_and_the_claims_the_plan_asks_for() -> None:
    assert MANIFEST["lifecycle"]["status"] == "draft"
    assert MANIFEST["version"] == "0.1.0"
    assert MANIFEST["provenance"]["license"] == "Apache-2.0"
    gate = MANIFEST["hook"]["gate"]
    assert gate["kind"] == "script"
    assert set(gate["on"]) == {"commit", "tool_use"}
    text = MANIFEST["description"]
    for word in ("Misses", "script", "hard link", "reverted", "case-sensitive", ".followups.md"):
        assert word in text


def test_the_suite_file_parses_and_its_cases_are_unique() -> None:
    suite = yaml.safe_load((scriptkit.ROOT / "base/task-scope/evals/suite.yaml").read_text(encoding="utf-8"))["suite"]
    names = [c["id"] for c in suite["cases"]]
    assert len(names) == len(set(names))
