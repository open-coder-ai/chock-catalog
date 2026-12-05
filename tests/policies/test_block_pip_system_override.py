"""block-pip-system-override: refused and allowed command lines as data, the guard run as a process, and its fail paths."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from policies import guardkit
from trees import ROOT

POLICY = "block-pip-system-override"
SCRIPT = ROOT / "base" / POLICY / "implementations" / f"{POLICY}.py"
GUARD = guardkit.load_guard(POLICY)
BLOCK, FAULT, OK = 1, 2, 0

REFUSED = [
    "pip install --break-system-packages requests",
    "pip3 install requests --break-system-packages",
    "pip3.12 install --break-system-packages requests",
    "python -m pip install --break-system-packages requests",
    "python3 -m pip install --break-system-packages -r requirements.txt",
    "python3.12 -m pip install --break-system-packages requests",
    "python -mpip install --break-system-packages requests",
    "py -3 -m pip install --break-system-packages requests",
    "uv pip install --break-system-packages requests",
    "pip install --break-system requests",
    "pip uninstall -y --break-system-packages requests",
    "cd app && pip install --break-system-packages -e .",
    "bash -lc 'pip install --break-system-packages requests'",
    'sh -c "python3 -m pip install --break-system-packages requests"',
    "env FOO=1 pip install --break-system-packages requests",
    "echo done; pip install --break-system-packages requests",
    "PIP_BREAK_SYSTEM_PACKAGES=1 pip install requests",
    "export PIP_BREAK_SYSTEM_PACKAGES=1",
    "export PIP_BREAK_SYSTEM_PACKAGES=true && pip install requests",
    "env PIP_BREAK_SYSTEM_PACKAGES=yes python -m pip install requests",
    "UV_BREAK_SYSTEM_PACKAGES=1 uv pip install requests",
    "pip config set global.break-system-packages true",
    "python3 -m pip config set install.break-system-packages 1",
    "echo 'break-system-packages = true' >> ~/.config/pip/pip.conf",
    "printf '[global]\\nbreak-system-packages=true\\n' > /etc/pip.conf",
    "echo '[global]\nbreak-system-packages = true' | tee -a pip.ini",
    "sudo pip install requests",
    "sudo pip3 install -r requirements.txt",
    "sudo -H pip install requests",
    "sudo python3 -m pip install requests",
    "doas pip install requests",
    "sudo -E env PATH=$PATH pip install requests",
    "sudo bash -c 'pip install requests'",
    "sudo pip uninstall -y requests",
    "cd /tmp && sudo pip install requests",
]
ALLOWED = [
    "pip install requests",
    "python -m pip install -r requirements.txt",
    "source .venv/bin/activate && pip install requests",
    ".venv/bin/pip install requests",
    "pip install --user requests",
    "python3 -m pip install --user requests",
    "python -m venv .venv",
    "python3 -m venv --system-site-packages .venv",
    "pipx install black",
    "uv pip install --system requests",
    "uv pip install requests",
    "sudo apt install python3-requests",
    "sudo apt-get install -y python3-pip",
    "pip download requests",
    "pip install --dry-run requests",
    "pip install --dry-run --break-system-packages requests",
    "pip list --outdated",
    "sudo pip list",
    "pip config get global.index-url",
    "pip config set global.index-url https://pypi.org/simple",
    "pip install --no-break-system-packages requests",
    "PIP_BREAK_SYSTEM_PACKAGES=0 pip install requests",
    "pip config set global.break-system-packages false",
    "echo 'pip install --break-system-packages is refused by this policy'",
    'echo "do not use --break-system-packages"',
    "grep -rn -- --break-system-packages docs/",
    "grep break-system-packages pip.conf",
    "git commit -m 'document sudo pip install'",
    "sudo systemctl restart nginx",
    "ls -la",
    "echo '[global]\nindex-url = https://pypi.org/simple' > pip.conf",
    "pip install --upgrade pip",
    "python --version",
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


def test_the_message_says_what_to_do_instead() -> None:
    message = GUARD.check("pip install --break-system-packages requests")
    assert message
    for need in ("information, not approval", "python -m venv .venv", "pipx", "--user", "their own shell"):
        assert need in message


def test_a_refusal_exits_1_with_the_message_on_stderr() -> None:
    assert verdict("sudo pip install requests") == BLOCK
    assert verdict.err.startswith("BLOCKED: ")


def test_an_allowed_command_exits_0_and_prints_nothing() -> None:
    assert verdict("pip install --user requests") == OK
    assert verdict.err == ""


@pytest.mark.parametrize("name", ["CHOCK_ALLOW", "CHOCK_ALLOW_ALL", "CHOCK_AGENT_COMMIT", "CLAUDECODE", "AI_AGENT"])
def test_no_variable_waives_a_refusal(name: str) -> None:
    assert verdict("sudo pip install requests", **{name: "block-pip-system-override"}) == BLOCK


def test_a_guard_fault_exits_2_never_a_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_raw: str) -> None:
        raise RuntimeError

    monkeypatch.setattr(GUARD, "check", boom)
    assert GUARD.run(["pip", "install", "x"]) == FAULT


def test_the_argv_is_read_when_no_raw_command_is_given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CHOCK_RAW_COMMAND", raising=False)
    assert GUARD.run(["sudo", "pip", "install", "requests"]) == BLOCK
    assert GUARD.run(["pip", "install", "requests"]) == OK


def test_a_missing_shared_module_is_a_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(GUARD, "FAULT", ImportError("chock_shellparse"))
    assert GUARD.run(["pip", "install", "x"]) == FAULT


def test_the_script_without_its_shared_module_exits_2() -> None:
    code = "import runpy, sys; sys.modules['chock_shellparse'] = None; runpy.run_path(sys.argv[1], run_name='__main__')"
    done = subprocess.run(
        [sys.executable, "-c", code, str(SCRIPT), "pip", "install", "x"], capture_output=True, text=True, check=False
    )
    assert done.returncode == FAULT
    assert "internal error (ModuleNotFoundError)" in done.stderr
