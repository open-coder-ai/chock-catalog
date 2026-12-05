"""ask-uncommitted-deletes as a process: the exit protocol, CHOCK_CAN_ASK, and a guard fault that is never a verdict."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from policies import guardkit
from policies.scriptkit import run_script_full
from policies.test_ask_uncommitted_deletes import ASK, GUARD, OK, POLICY, build

ENTRY = f"{POLICY}.py"


def run(repo: Path, command: str, **env: str) -> tuple[int, str]:
    clean = {k: v for k, v in os.environ.items() if k != "CHOCK_CAN_ASK"}
    proc = run_script_full(POLICY, ENTRY, repo, env={**clean, "CHOCK_RAW_COMMAND": command, **env})
    return proc.returncode, proc.stderr


def test_an_ask_exits_3_and_prints_the_prompt_first(tmp_path: Path) -> None:
    code, err = run(build(tmp_path), "rm notes.txt")
    assert code == ASK
    assert err.startswith("CONFIRM: ")
    assert "notes.txt (untracked)" in err


def test_correct_work_exits_0_in_silence(tmp_path: Path) -> None:
    assert run(build(tmp_path), "rm -rf dist") == (OK, "")


def test_the_command_is_read_from_argv_when_the_engine_sets_no_raw_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(build(tmp_path))
    monkeypatch.delenv("CHOCK_RAW_COMMAND", raising=False)
    assert GUARD.run(["rm", "notes.txt"]) == ASK
    assert GUARD.run(["ls"]) == OK


def test_where_the_client_cannot_prompt_the_command_goes_through_with_a_note(tmp_path: Path) -> None:
    code, err = run(build(tmp_path), "rm notes.txt", CHOCK_CAN_ASK="0")
    assert code == OK
    assert err.startswith("ask-uncommitted-deletes: let through, this client cannot prompt here: ")
    assert "notes.txt (untracked)" in err


def test_where_the_client_cannot_prompt_correct_work_stays_silent(tmp_path: Path) -> None:
    assert run(build(tmp_path), "rm -rf dist", CHOCK_CAN_ASK="0") == (OK, "")


@pytest.mark.parametrize("can_ask", ["1", ""])
def test_any_other_value_still_asks(can_ask: str, tmp_path: Path) -> None:
    assert run(build(tmp_path), "rm notes.txt", CHOCK_CAN_ASK=can_ask)[0] == ASK


def test_git_missing_exits_2_and_says_nothing_was_checked(tmp_path: Path) -> None:
    code, err = run(build(tmp_path), "rm notes.txt", PATH=str(tmp_path))
    assert code == 2
    assert "internal error" in err
    assert "command not checked" in err


def test_a_missing_shared_module_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(GUARD, "FAULT", ImportError("chock_shellparse"))
    assert GUARD.run(["rm", "x"]) == 2


def test_the_guard_ships_the_shared_parser_it_imports() -> None:
    assert POLICY in guardkit.policies_with_shellparse()


def test_an_unexpected_exception_is_a_fault_never_a_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(build(tmp_path))
    monkeypatch.setattr(GUARD, "check", lambda *_: (_ for _ in ()).throw(RuntimeError("boom")))
    assert GUARD.run(["rm", "notes.txt"]) == 2
    assert "internal error (RuntimeError); command not checked" in capsys.readouterr().err


def test_the_in_process_run_lets_a_command_through_where_the_client_cannot_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(build(tmp_path))
    monkeypatch.setenv("CHOCK_CAN_ASK", "0")
    assert GUARD.run(["rm", "notes.txt"]) == OK
    assert "let through, this client cannot prompt here" in capsys.readouterr().err


def test_an_unimportable_helper_is_a_fault_not_a_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    """The imports sit outside run(): a broken copy must still exit 2 and say the command was not checked."""
    monkeypatch.setitem(sys.modules, "delete_shapes", None)
    broken = guardkit.load_guard(POLICY)
    assert isinstance(broken.FAULT, ImportError)
    assert broken.run(["rm", "x"]) == 2
