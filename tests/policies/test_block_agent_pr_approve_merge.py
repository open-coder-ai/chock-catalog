"""block-agent-pr-approve-merge: refused and allowed command lines as data, the guard run as a process, and its fail paths."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from policies import guardkit
from trees import ROOT

POLICY = "block-agent-pr-approve-merge"
SCRIPT = ROOT / "base" / POLICY / "implementations" / f"{POLICY}.py"
GUARD = guardkit.load_guard(POLICY)
BLOCK, FAULT, OK = 1, 2, 0

REFUSED = [
    "gh pr merge 5",
    "gh pr merge 5 --squash --auto",
    "gh pr merge --delete-branch",
    "gh pr -R o/r merge 5",
    "gh pr merge --repo o/r 5",
    "cd app && gh pr merge 5",
    "bash -c 'gh pr merge 5'",
    "/usr/bin/gh pr merge 5",
    "GH_TOKEN=x gh pr merge 5",
    "gh pr create --fill && gh pr merge --auto",
    "gh pr review 5 --approve",
    "gh pr review --approve -b ok",
    "gh pr review 5 -a",
    "gh pr review 5 -ab ok",
    "gh pr review 5 --appr",
    "gh pr review -R o/r 5 --approve",
    "gh api -X PUT repos/o/r/pulls/5/merge",
    "gh api repos/o/r/pulls/5/merge -X PUT -f merge_method=squash",
    "gh api --method PUT /repos/o/r/pulls/5/merge",
    "gh api repos/o/r/pulls/5/merge -f merge_method=squash",
    "gh api repos/{owner}/{repo}/pulls/$N/merge --method=PUT",
    "gh api https://api.github.com/repos/o/r/pulls/5/merge -XPUT",
    "gh api repos/o/r/pulls/5/reviews -f event=APPROVE",
    "gh api repos/o/r/pulls/5/reviews -X POST -F event=APPROVE -f body=ok",
    "gh api repos/o/r/pulls/5/reviews --raw-field event=approve",
    "gh api repos/o/r/pulls/5/reviews/9/events -f event=APPROVE",
    "gh api repos/o/r/pulls/5/reviews --input - <<< '{\"event\":\"APPROVE\"}'",
    "gh api repos/o/r/pulls/5/reviews --input - <<'EOF'\n{\"event\": \"APPROVE\"}\nEOF",
    "gh api graphql -f query='mutation { mergePullRequest(input:{pullRequestId:\"x\"}) { clientMutationId } }'",
    "gh api graphql -f query='mutation{addPullRequestReview(input:{pullRequestId:\"x\",event:APPROVE}){clientMutationId}}'",
]
ALLOWED = [
    "gh pr create --title t --body b",
    "gh pr create --fill",
    "gh pr view 5",
    "gh pr view 5 --json state",
    "gh pr list",
    "gh pr diff 5",
    "gh pr checks 5",
    "gh pr status",
    "gh pr checkout 5",
    "gh pr ready 5",
    "gh pr review 5 --comment -b hi",
    "gh pr review 5 -c -b hi",
    "gh pr review 5 --request-changes -b no",
    "gh pr comment 5 -b hi",
    "gh pr merge --disable-auto 5",
    "gh api repos/o/r/pulls/5",
    "gh api repos/o/r/pulls/5/merge",
    "gh api -X GET repos/o/r/pulls/5/merge",
    "gh api repos/o/r/pulls/5/reviews",
    "gh api repos/o/r/pulls/5/reviews -f event=COMMENT -f body=hi",
    "gh api repos/o/r/pulls/5/reviews -f event=REQUEST_CHANGES -f body=no",
    "gh api repos/o/r/pulls/5/comments -f body=hi",
    "gh api repos/o/r/pulls/5/files --paginate",
    "gh api graphql -f query='query{viewer{login}}'",
    "gh api repos/o/r/issues -f title=t",
    "gh issue view 5",
    "git merge main",
    "git commit -m 'gh pr merge is refused'",
    "echo 'gh pr review --approve'",
    "gh pr create --body \"$(cat <<'EOF'\nDo not run gh pr merge or gh pr review --approve\nEOF\n)\"",
    "grep -rn 'gh pr merge' docs/",
    "ls -la",
]


def verdict(command: str, **env: str) -> int:
    """The guard's exit code for a command line, run as the engine runs it."""
    clean = {k: v for k, v in os.environ.items() if k != "CHOCK_RAW_COMMAND"}
    done = subprocess.run(
        [sys.executable, str(SCRIPT)],
        env={**clean, "CHOCK_RAW_COMMAND": command, **env},
        capture_output=True,
        text=True,
        check=False,
    )
    verdict.err = done.stderr
    return done.returncode


verdict.err = ""


def test_the_case_lists_are_big_enough() -> None:
    assert len(REFUSED) >= 20
    assert len(ALLOWED) >= 20


@pytest.mark.parametrize("command", REFUSED)
def test_refused(command: str) -> None:
    assert GUARD.check(command) is not None, command


@pytest.mark.parametrize("command", ALLOWED)
def test_allowed(command: str) -> None:
    assert GUARD.check(command) is None, command


def test_the_message_names_the_real_control() -> None:
    message = GUARD.check("gh pr merge 5")
    assert message
    for need in ("A person reviews and merges", "gh pr review --comment", "curl", "token's scope", "repository's rules"):
        assert need in message


def test_a_refusal_exits_1_with_the_message_on_stderr() -> None:
    assert verdict("gh pr merge 5") == BLOCK
    assert verdict.err.startswith("BLOCKED: ")


def test_an_allowed_command_exits_0_and_prints_nothing() -> None:
    assert verdict("gh pr view 5") == OK
    assert verdict.err == ""


@pytest.mark.parametrize("name", ["CHOCK_ALLOW", "CHOCK_ALLOW_ALL", "CLAUDECODE", "AI_AGENT"])
def test_no_variable_waives_a_refusal(name: str) -> None:
    assert verdict("gh pr merge 5", **{name: POLICY}) == BLOCK


def test_a_guard_fault_exits_2_never_a_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_raw: str) -> None:
        raise RuntimeError

    monkeypatch.setattr(GUARD, "check", boom)
    assert GUARD.run(["gh", "pr", "merge"]) == FAULT


def test_the_argv_is_read_when_no_raw_command_is_given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CHOCK_RAW_COMMAND", raising=False)
    assert GUARD.run(["gh", "pr", "merge", "5"]) == BLOCK
    assert GUARD.run(["gh", "pr", "view", "5"]) == OK


def test_a_missing_shared_module_is_a_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(GUARD, "FAULT", ImportError("chock_shellparse"))
    assert GUARD.run(["gh", "pr", "merge"]) == FAULT


def test_the_script_without_its_shared_module_exits_2() -> None:
    code = "import runpy, sys; sys.modules['chock_shellparse'] = None; runpy.run_path(sys.argv[1], run_name='__main__')"
    done = subprocess.run(
        [sys.executable, "-c", code, str(SCRIPT), "gh", "pr", "merge"], capture_output=True, text=True, check=False
    )
    assert done.returncode == FAULT
    assert "internal error (ModuleNotFoundError)" in done.stderr
