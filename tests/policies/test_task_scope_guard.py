"""task-scope: git and shell failure paths, the shell guard's forms, and absolute paths."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from policies import guardkit
from policies import task_scope_cases as tc

ts = guardkit.load_guard("task-scope", "taskscope")

gate = guardkit.load_guard("task-scope", "task-scope-gate")
shell_guard = guardkit.load_guard("task-scope", "task-scope")


def failing(code: int = 128):
    def fake(*_a: object, **_k: object) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess([], code, b"", b"fatal: no")

    return fake


def raising(*_a: object, **_k: object) -> None:
    raise OSError


def test_git_failures_become_scope_errors_and_a_refusal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tc.build(tmp_path, {})
    monkeypatch.chdir(repo)
    ok = subprocess.CompletedProcess([], 0, b"", b"")
    calls = iter([ok, failing()()])
    monkeypatch.setattr(ts, "_git", lambda *_a, **_k: next(calls))
    with pytest.raises(ts.ScopeError, match="ls-tree"):
        ts.read_scope(repo)
    calls = iter([ok, subprocess.CompletedProcess([], 0, b"100644 blob x\tf", b""), failing()()])
    monkeypatch.setattr(ts, "_git", lambda *_a, **_k: next(calls))
    with pytest.raises(ts.ScopeError, match="git show"):
        ts.read_scope(repo)
    monkeypatch.setattr(ts, "_git", raising)
    with pytest.raises(ts.ScopeError, match="could not run"):
        ts.read_scope(repo)
    assert ts.head_blob(repo, "docs/guide.md") is None


def test_the_gate_refuses_when_git_cannot_read_the_staged_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(Exception, match="git diff --cached failed"):
        gate.staged_paths(tmp_path)
    code, message = tc.run_gate(tmp_path, tc.C, {})
    assert code == 1
    assert "refusing rather than allowing it unread" in message


def test_a_link_to_the_repo_root_resolves_to_the_empty_path(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    (repo / "up").symlink_to(".")
    assert ts.resolved(repo, "up") == ""


@pytest.mark.parametrize(
    "command",
    [
        "git restore -s HEAD~1 docs/guide.md",
        "git restore --source=HEAD~2 docs/guide.md",
        "git checkout HEAD~1 -- docs/guide.md",
        "git checkout main -- docs/guide.md",
        "git rm docs/guide.md",
        "git mv docs/guide.md docs/g2.md",
        "rm -- docs/guide.md",
        "rm ../outside.txt",
    ],
)
def test_more_shell_forms_outside_the_scope_are_refused(tmp_path: Path, command: str) -> None:
    repo = tc.build(tmp_path, {})
    assert tc.run_guard(repo, command)[0] == 1


def test_the_guard_reads_paths_from_a_subfolder_and_outside_a_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tc.build(tmp_path, {})
    sub = repo / "src" / "auth"
    assert tc.run_guard(sub, "echo x > login.py")[0] == 0
    assert tc.run_guard(repo / "docs", "echo x > guide.md")[0] == 1
    monkeypatch.chdir(tmp_path)
    assert shell_guard.top_and_prefix() == (tmp_path, "")


def test_a_guard_fault_is_reported_as_a_fault_never_a_block(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(_raw: str) -> None:
        raise RuntimeError("x")

    monkeypatch.setattr(shell_guard, "check", boom)
    assert shell_guard.run(["echo"]) == 2
    assert "internal error" in capsys.readouterr().err


def test_the_gate_main_prints_the_reason_and_returns_the_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tc.build(tmp_path, {})
    monkeypatch.setattr(
        gate.json, "load", lambda _f: {"event": "tool_use", "repo_root": str(repo), "writes": {"docs/guide.md": "x\n"}}
    )
    assert gate.main() == 1
    assert "outside this task's scope" in capsys.readouterr().err
    monkeypatch.setattr(gate.json, "load", lambda _f: {"event": "tool_use", "repo_root": str(repo), "writes": {}})
    assert gate.main() == 0


@pytest.mark.parametrize(
    "command", ["git status", "git diff docs/guide.md", "git log -- docs/guide.md", "pytest tests/auth"]
)
def test_commands_that_write_nothing_are_not_read_as_writes(tmp_path: Path, command: str) -> None:
    assert tc.run_guard(tc.build(tmp_path, {}), command)[0] == 0


@pytest.mark.parametrize(
    "command",
    [
        "git restore docs/guide.md",
        "git restore --staged docs/guide.md",
        "git restore -s HEAD docs/guide.md",
        "git restore --source=HEAD docs/guide.md",
        "git checkout -- docs/guide.md",
        "git checkout HEAD -- docs/guide.md",
        "git checkout -b feature",
    ],
)
def test_restoring_head_or_the_index_is_the_revert_the_refusal_asks_for(tmp_path: Path, command: str) -> None:
    assert tc.run_guard(tc.build(tmp_path, {}), command)[0] == 0


def test_a_scratch_file_outside_the_repo_is_not_judged(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    scratch = str(tmp_path / "scratch" / "notes.py")
    assert tc.run_gate(repo, tc.T, {scratch: "n\n"})[0] == 0
    assert tc.run_gate(repo, tc.T, {"C:/Users/x/notes.py": "n\n", "\\\\host\\share\\a": "n\n"})[0] == 0
    assert tc.run_guard(repo, f"echo x > {scratch}")[0] == 0


def test_an_absolute_path_inside_the_repo_is_judged_repo_relative(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    assert tc.run_gate(repo, tc.T, {str(repo / "src/auth/x.py"): "x\n"})[0] == 0
    code, message = tc.run_gate(repo, tc.T, {str(repo / "docs/guide.md"): "x\n"})
    assert code == 1
    assert "docs/guide.md" in message
    assert str(repo) not in message
    assert tc.run_guard(repo, f"echo x > {repo}/docs/guide.md")[0] == 1
    assert tc.run_guard(repo, f"echo x > {repo}/src/auth/x.py")[0] == 0


def test_a_relative_path_that_climbs_out_of_the_repo_stays_refused(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    assert tc.run_gate(repo, tc.T, {"../notes.py": "n\n"})[0] == 1
    assert tc.run_guard(repo, "echo x > ../notes.py")[0] == 1


def test_the_repo_root_itself_is_not_a_file(tmp_path: Path) -> None:
    repo = tc.build(tmp_path, {})
    assert ts.relative(repo, str(repo)) == ""
    assert ts.relative(repo, str(repo.resolve() / "a" / ".." / "b.py")) == "b.py"
