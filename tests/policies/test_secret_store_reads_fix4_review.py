"""block-secret-store-reads: PowerShell parameter parsing, key-file globs, more secret CLIs and nesting limits.

Every command is text handed to the guard; none is run. Names and hosts are made up.
"""

from __future__ import annotations

import shlex

import pytest
from policies import guardkit

guard = guardkit.load_guard("block-secret-store-reads")
BLOCK, ASK, OK = 1, 3, 0

STORES = ("~/.aws/credentials", "~/.ssh/id_ed25519", "~/.kube/config", "~/.netrc", ".env")
EXTRA = (
    "-OutVariable v",
    "-ov v",
    "-OutBuffer 1",
    "-ob 1",
    "-InformationVariable iv -Force",
    "-iv iv",
    "-InformationAction Continue",
    "-infa Continue",
    "-WarningAction Stop",
    "-wa Stop",
    "-WarningVariable w",
    "-wv w",
    "-ErrorAction Stop",
    "-ea Stop",
    "-ErrorVariable e",
    "-ev e",
    "-PipelineVariable p",
    "-pv p",
    "-ProgressAction Ignore",
    "-Credential $c",
    "-ToSession $s",
    "-FromSession $s",
    "-SomethingNew x",
)
PARAMETERS = [f"Copy-Item {extra} {store} C:\\Temp\\x" for extra in EXTRA for store in STORES]
PARAMETERS += [f"Copy-Item {extra} {store}" for extra in EXTRA for store in STORES]
PARAMETERS += [
    "cpi -OutVariable v ~/.netrc C:\\Temp\\x",
    "pwsh -c 'Copy-Item -OutBuffer 1 ~/.netrc C:\\Temp\\x'",
    "Copy-Item -OutVariable v ~/.netrc",
    "Compress-Archive -OutVariable v ~/.netrc C:\\Temp\\a.zip",
]
ARRAYS = [f"Copy-Item -Path notes.txt, {store}" for store in STORES]
ARRAYS += [f"Copy-Item -LiteralPath notes.txt, {store} -Force" for store in STORES]
ARRAYS += [
    "Copy-Item -Path .env.example, .env",
    "Copy-Item -Path notes.txt , ~/.netrc",
    "Copy-Item notes.txt, ~/.netrc C:\\Temp",
    "Compress-Archive -Path notes.txt, ~/.netrc -DestinationPath a.zip",
]
KEYS = [
    "cat config/*.key",
    "cd config && cat *.key",
    "cat master*.key",
    "cat mas*.key",
    "cat master.*",
    "cat certs/master.key",
    "find . -name 'master*.key' -exec cat {} +",
    "Copy-Item config\\*.key C:\\Temp",
]
PRINTERS = [
    "pass show demo/db",
    "op read op://demo/db/password",
    "op item get demo --reveal",
    "bw get password demo",
    "secret-tool lookup service demo",
    "keyring get demo user",
    "gcloud auth application-default print-access-token",
    "Get-Secret -Name demo -AsPlainText",
    "iconv -f utf-8 -t ascii ~/.netrc",
]
ORDINARY = [
    "cat *.key",
    "cat certs/*.key",
    "head -1 *.key",
    "find . -name '*.key' -exec cat {} +",
    "cp *.key backup/",
    "mv *.key certs/",
    "tar czf certs.tgz *.key",
    "openssl rsa -in *.key -check -noout",
    "grep -l BEGIN *.key",
    "sort i18n/*.key",
    "Copy-Item *.key certs\\",
    "cat server.key",
    "cat ma*",
    "cat Ma*",
    "vault read sys/health",
    "vault read -format=json sys/seal-status",
    "pass ls",
    "op item list",
    "bw list items",
    "keyring --help",
    "Get-Secret -Name demo",
    "Copy-Item -Force notes.txt C:\\Temp",
    "Copy-Item -ErrorAction Stop notes.txt ~/.netrc.bak.example",
    "Copy-Item -Path notes.txt, todo.txt -Destination C:\\Temp",
    "Copy-Item -Verbose -Path .env.example .env",
    "echo $(date) $(pwd) $(git rev-parse HEAD)",
    "echo " + "$(echo " * 8 + "hi" + ")" * 8,
    "eval " * 8 + "echo hi",
]


def code(command: str, monkeypatch: pytest.MonkeyPatch) -> int:
    try:
        argv = shlex.split(command)
    except ValueError:
        argv = command.split()
    monkeypatch.delenv("CHOCK_TOOL", raising=False)
    monkeypatch.setenv("CHOCK_RAW_COMMAND", command)
    return guard.run(argv)


@pytest.mark.parametrize("command", PARAMETERS + ARRAYS + KEYS + PRINTERS)
def test_a_read_is_refused(command: str, monkeypatch: pytest.MonkeyPatch) -> None:
    assert code(command, monkeypatch) == BLOCK


@pytest.mark.parametrize("command", ORDINARY)
def test_ordinary_work_is_allowed(command: str, monkeypatch: pytest.MonkeyPatch) -> None:
    assert code(command, monkeypatch) == OK


@pytest.mark.parametrize(
    "command",
    [
        "echo " + "$(" * 24 + "echo hi" + ")" * 24,
        "echo " + "$(true) " * 300,
        "eval " * 700 + "echo hi",
    ],
    ids=["nested", "many", "eval"],
)
def test_a_command_too_deep_to_judge_is_refused(command: str, monkeypatch: pytest.MonkeyPatch) -> None:
    assert code(command, monkeypatch) == BLOCK


def test_a_recursion_error_is_a_refusal(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def overflow(_raw: str) -> None:
        raise RecursionError

    monkeypatch.setattr(guard, "check", overflow)
    assert code("echo hi", monkeypatch) == BLOCK
    assert "too deeply" in capsys.readouterr().err


def test_a_refused_pattern_says_to_name_the_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert code("cat config/*.key", monkeypatch) == BLOCK
    assert "name the file" in capsys.readouterr().err
