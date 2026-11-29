"""protect-ci-workflows: the constructs that make a file CI (a workflow's `uses: ./dir`, a GitLab `include:`), read from text."""

from __future__ import annotations

import io
from unittest import mock

import pytest
from policies import scriptkit

GATE = scriptkit.load("protect-ci-workflows", "protect-ci-workflows-gate.py")


@pytest.mark.parametrize(
    ("text", "names"),
    [
        ("include: 'a.yml'\n", ["a.yml"]),
        ('include: [a.yml, "/b/c.yaml"]\n', ["a.yml", "b/c.yaml"]),
        (
            "include:\n  - local: /x/y.yml\n  - project: p\n    file: z.yml\n  - template: T.gitlab-ci.yml\n",
            ["x/y.yml"],
        ),
        ("include:\n  - 'ci/*.yml'\n  - https://e.com/r.yml\nstages: [a]\n  - not-yml\n", ["ci/*.yml"]),
        ("stages: [a]\njob:\n  script: x\n", []),
    ],
)
def test_the_local_gitlab_includes_are_read_from_the_pipeline(text: str, names: list[str]) -> None:
    assert GATE.gitlab_includes("/nonexistent", {".gitlab-ci.yml": text}) == names


def test_an_action_is_one_a_workflow_calls_with_uses_dot_slash() -> None:
    workflow = "jobs:\n  a:\n    steps:\n      - uses: ./bot\n      - uses: ./.github/actions/x@v1\n      - uses: actions/checkout@v4\n"
    assert GATE.called_actions("/nonexistent", {".github/workflows/ci.yml": workflow}) == {
        "bot/action.yml",
        "bot/action.yaml",
        ".github/actions/x@v1/action.yml",
        ".github/actions/x@v1/action.yaml",
    }


def test_a_git_that_cannot_run_reads_as_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(GATE.subprocess, "run", mock.Mock(side_effect=OSError))
    assert GATE.git("/nonexistent", "status") == ""


def test_a_judged_write_that_drives_no_ci_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = '{"event": "tool_use", "repo_root": "/nonexistent", "writes": {"src/app.py": "x = 1\\n"}}'
    monkeypatch.setattr(GATE.sys, "stdin", io.StringIO(payload))
    assert GATE.main() == 0
