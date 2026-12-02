"""block-commit-trailers: the commit-msg script against temporary git repositories, and the engine's answer to its ask."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from chock.gate import runner
from policies import scriptkit

POLICY = "block-commit-trailers"
NAME = "block-commit-trailers-commit-msg.py"
LIST = ".chock/commit-trailers.json"
CRASH = ("traceback (most recent call last)", "syntax error", "syntaxerror")
AGENT_MARKERS = ({"CLAUDECODE": "1"}, {"AI_AGENT": "some-agent_1_agent"}, {runner.AGENT_COMMIT_ENV: "1"})
mod = scriptkit.load(POLICY, NAME)

CLAUDE = {"key": "Co-Authored-By", "value_regex": "(?i)claude|copilot|cursor"}
ANY_CO = {"key": "Co-Authored-By"}
SIGNED = "Signed-off-by: A Person <a@example.invalid>"
BOT = "Co-Authored-By: Claude <noreply@example.invalid>"


def listing(*banned: dict[str, str]) -> str:
    return json.dumps({"banned": list(banned)})


def make_repo(tmp_path: Path, config: str | None) -> Path:
    repo = scriptkit.init_repo(tmp_path / "r", {"README.txt": "base\n"})
    if config is not None:
        scriptkit.write(repo, {LIST: config})
    return repo


def run_on(repo: Path, text: str) -> tuple[int, str]:
    message = repo / "MSG"
    message.write_text(text, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(scriptkit.script_path(POLICY, NAME)), str(message)],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert not any(bad in proc.stderr.lower() for bad in CRASH)
    return proc.returncode, proc.stderr


def test_the_manifest_declares_the_script_on_commit_msg_and_no_gate() -> None:
    manifest = scriptkit.manifest(POLICY)
    assert manifest["hook"] == {"script": {"on": ["commit-msg"]}}
    assert manifest["artifact"] == "rule"
    assert manifest["lifecycle"]["status"] == "draft"
    assert "CI does not run this check" in manifest["description"]


REFUSED = {
    "a banned key as a trailer": (listing(ANY_CO), f"Add parser\n\nBody.\n\n{BOT}\n"),
    "the key in lower case": (listing(ANY_CO), f"Add parser\n\nBody.\n\n{BOT.lower()}\n"),
    "the key in upper case": (listing(ANY_CO), f"Add parser\n\nBody.\n\n{BOT.upper()}\n"),
    "the list spells the key in lower case": (listing({"key": "co-authored-by"}), f"Add parser\n\n{BOT}\n"),
    "a matching value_regex": (listing(CLAUDE), f"Add parser\n\n{SIGNED}\n{BOT}\n"),
    "the banned trailer first in the block": (listing(CLAUDE), f"Add parser\n\n{BOT}\n{SIGNED}\n"),
    "a second entry of the list": (listing(CLAUDE, {"key": "Generated-by"}), "Add parser\n\nGenerated-by: a tool\n"),
    "a folded trailer value": (listing(CLAUDE), "Add parser\n\nCo-Authored-By: A Name\n <claude@example.invalid>\n"),
    "a comment line above it": (listing(ANY_CO), f"Add parser\n\n# note\n{BOT}\n"),
    "a verbose diff below the scissors": (
        listing(ANY_CO),
        f"Add parser\n\n{BOT}\n# ------------------------ >8 ------------------------\n+Co-Authored-By: x\n",
    ),
}

ALLOWED = {
    "no list file": (None, f"Add parser\n\n{BOT}\n"),
    "an empty list": (listing(), f"Add parser\n\n{BOT}\n"),
    "no banned key in the file": ("{}", f"Add parser\n\n{BOT}\n"),
    "a banned key in the body, not the trailer block": (
        listing(ANY_CO),
        f"Add parser\n\n{BOT}\n\nMore body text.\n\n{SIGNED}\n",
    ),
    "a banned key in the subject": (listing(ANY_CO), "Co-Authored-By: how git reads it\n\nBody.\n"),
    "a value the regex does not match": (
        listing(CLAUDE),
        "Add parser\n\nCo-Authored-By: A Colleague <c@example.invalid>\n",
    ),
    "Signed-off-by": (listing(ANY_CO, CLAUDE), f"Add parser\n\n{SIGNED}\n"),
    "no trailer at all": (listing(ANY_CO), "Add parser\n\nBody only.\n"),
    "the banned line only in a comment": (listing(ANY_CO), f"Add parser\n\nBody.\n# {BOT}\n"),
    "the banned line only below the scissors": (
        listing(ANY_CO),
        f"Add parser\n\nBody.\n# ------------------------ >8 ------------------------\n{BOT}\n",
    ),
    "an empty message": (listing(ANY_CO), ""),
}


@pytest.mark.parametrize(("config", "text"), REFUSED.values(), ids=REFUSED.keys())
def test_a_banned_trailer_asks(config: str, text: str, tmp_path: Path) -> None:
    code, err = run_on(make_repo(tmp_path, config), text)
    assert code == 3
    assert err.startswith("block-commit-trailers: this repo bans the trailer '")
    assert "CHOCK_ALLOW=block-commit-trailers" in err
    assert "never sets it" in err


@pytest.mark.parametrize(("config", "text"), ALLOWED.values(), ids=ALLOWED.keys())
def test_correct_work_is_allowed(config: str | None, text: str, tmp_path: Path) -> None:
    assert run_on(make_repo(tmp_path, config), text) == (0, "")


def test_the_refusal_names_the_trailer_line(tmp_path: Path) -> None:
    code, err = run_on(make_repo(tmp_path, listing(CLAUDE)), f"Add parser\n\n{SIGNED}\n{BOT}\n")
    assert code == 3
    assert f"'{BOT}'" in err


def test_the_script_parses_trailers_as_git_does(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, None)
    text = f"Add parser\n\nBody.\n\n{SIGNED}\n{BOT}\n"
    git_out = subprocess.run(
        ["git", "interpret-trailers", "--parse", "--no-divider"],  # noqa: S607
        input=text,
        capture_output=True,
        text=True,
        cwd=repo,
        check=True,
    ).stdout.splitlines()
    assert [f"{key}: {value}" for key, value in mod.trailers(text)[0]] == git_out


@pytest.mark.parametrize(
    "config",
    [
        "{",
        "[]",
        '{"banned": "Co-Authored-By"}',
        '{"banned": ["Co-Authored-By"]}',
        '{"banned": [{}]}',
        '{"banned": [{"key": ""}]}',
        '{"banned": [{"key": 3}]}',
        '{"banned": [{"key": "A", "value_regex": 3}]}',
        '{"banned": [{"key": "A", "value_regex": "("}]}',
    ],
)
def test_an_unusable_list_refuses_the_commit(config: str, tmp_path: Path) -> None:
    code, err = run_on(make_repo(tmp_path, config), f"Add parser\n\n{BOT}\n")
    assert code == 2
    assert err.startswith("block-commit-trailers: ")
    assert "commit message not checked" in err


def test_an_unreadable_list_refuses_the_commit(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, None)
    (repo / LIST).mkdir(parents=True)  # a folder where the file belongs
    assert run_on(repo, "Add parser\n")[0] == 0  # not a file: no list
    (repo / LIST).rmdir()
    (repo / LIST).write_bytes(b"\xff\xfe")
    assert run_on(repo, "Add parser\n")[0] == 2


def test_a_missing_or_extra_argument_refuses_the_commit(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, listing(ANY_CO))
    for args in ([], ["a", "b"]):
        proc = subprocess.run(
            [sys.executable, str(scriptkit.script_path(POLICY, NAME)), *args],
            cwd=repo,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2
        assert "one argument" in proc.stderr


def test_an_unreadable_message_refuses_the_commit(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, listing(ANY_CO))
    proc = subprocess.run(
        [sys.executable, str(scriptkit.script_path(POLICY, NAME)), str(repo / "absent")],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert "the message is unreadable (FileNotFoundError)" in proc.stderr


def test_a_missing_git_is_a_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_git(*_args: object, **_kwargs: object) -> None:
        raise FileNotFoundError("git")

    monkeypatch.setattr(mod.subprocess, "run", no_git)
    assert mod.trailers("x\n") == ([], "git is not runnable (FileNotFoundError)")


def test_a_failing_git_is_a_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    failed = subprocess.CompletedProcess([], 1, stdout="", stderr="")
    monkeypatch.setattr(mod.subprocess, "run", lambda *_args, **_kwargs: failed)
    assert mod.trailers("x\n") == ([], "`git interpret-trailers` failed")


# ── the engine settles the ask: a person's CHOCK_ALLOW allows, an agent's commit is refused ──
@pytest.fixture
def asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in (
        runner.ALLOW_ENV,
        runner.AGENT_COMMIT_ENV,
        "CLAUDECODE",
        "AI_AGENT",
        runner.ROLLOUT_ENV,
        runner.GATE_LOG_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    repo = make_repo(tmp_path, listing(CLAUDE))
    assert run_on(repo, f"Add parser\n\n{BOT}\n")[0] == runner.EXIT_ASK
    return repo


def settle(repo: Path) -> int:
    return runner.script_verdict(POLICY, "commit-msg", runner.EXIT_ASK, repo)


def test_an_ask_with_no_answer_is_refused(asked: Path) -> None:
    assert settle(asked) == 1


def test_a_persons_allow_lets_the_commit_go(asked: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(runner.ALLOW_ENV, POLICY)
    assert settle(asked) == 0


def test_an_allow_naming_another_policy_does_not_answer(asked: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(runner.ALLOW_ENV, "limit-diff-size")
    assert settle(asked) == 1


@pytest.mark.parametrize("marker", AGENT_MARKERS, ids=lambda m: next(iter(m)))
def test_an_agents_commit_is_refused_even_with_the_allow(
    asked: Path, monkeypatch: pytest.MonkeyPatch, marker: dict[str, str]
) -> None:
    monkeypatch.setenv(runner.ALLOW_ENV, POLICY)
    for name, value in marker.items():
        monkeypatch.setenv(name, value)
    assert settle(asked) == 1
