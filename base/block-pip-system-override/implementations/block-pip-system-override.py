#!/bin/sh
# fmt: off
"exec" "$(command -v python3 || command -v python)" "$0" "$@"
# fmt: on
# Refuse pip's system-packages override and pip run as root; nothing an agent sets lifts it.
# Exit 1 blocks (the first line printed is the reason), exit 2 reports a guard fault, exit 0 allows.
# Friction, not a boundary: scripts, aliases, `su -c`, requirements files and outside variables are out of reach.

from __future__ import annotations

import os
import re
import shlex
import sys

FAULT: ImportError | None = None
try:
    from chock_shellparse import Cmd, abbreviates, commands, positionals, writes_files
except ImportError as exc:  # a missing shared module is a fault, never a verdict; run() reports it
    FAULT = exc

BLOCK = 1
FAULTED = 2
FLAG = "--break-system-packages"
FLAG_FLOOR = len("--break")  # pip reads any unambiguous prefix of a long option
SETTINGS = ("PIP_BREAK_SYSTEM_PACKAGES", "UV_BREAK_SYSTEM_PACKAGES")
FALSE = frozenset({"", "0", "false", "no", "off"})
MARK = "CHOCK_PIP_ELEVATED"  # sudo, doas and pkexec are unwrapped by the shared reader; this marks what ran behind one
ELEVATOR = re.compile(r"(?<![\w.-])((?:[\w./-]*/)?(?:sudo|doas|pkexec))(?![\w.-])")
PIP = re.compile(r"pip\d*(?:\.\d+)*")
PYTHON = re.compile(r"(?:python|pypy|py)\d*(?:\.\d+)*")
SETTING = re.compile(r"break[-_]system[-_]packages\s*[=:]?\s*(\w*)", re.IGNORECASE)
CHANGES = frozenset({"install", "uninstall", "sync"})
PIP_VALUES = frozenset(
    {"--python", "--proxy", "--log", "--retries", "--timeout", "--cache-dir", "--trusted-host", "--cert"}
)
UV_VALUES = frozenset({"--directory", "--project", "--config-file", "--cache-dir", "--color"})
WHY = (
    "pip's refusal is information, not approval: {why}. The system Python belongs to the operating system, and "
    "forcing packages into it can break the tools that depend on it. Use a virtualenv (`python -m venv .venv`, then "
    "`.venv/bin/pip install ...`), `pipx install <tool>` for a command-line tool, or `pip install --user`. A person "
    "who means it runs the command from their own shell; nothing an agent sets lifts this refusal."
)


def pip_args(cmd: Cmd) -> tuple[bool, list[str]] | None:
    """(is uv, the arguments after `pip`) when the command is a pip form (pip, python -m pip, py -m pip, uv pip), else None."""
    if PIP.fullmatch(cmd.name):
        return False, cmd.args
    if cmd.name == "uv" and positionals(cmd.args, UV_VALUES)[:1] == ["pip"]:
        return True, cmd.args[cmd.args.index("pip") + 1 :]
    if PYTHON.fullmatch(cmd.name):
        for at, arg in enumerate(cmd.args):
            if arg == "-mpip" or (arg == "-m" and cmd.args[at + 1 : at + 2] == ["pip"]):
                return False, cmd.args[at + 1 + (arg == "-m") :]
            if not arg.startswith("-"):  # a script or module other than pip
                break
    return None


def sets_flag(args: list[str]) -> bool:
    return any(arg.startswith("--") and abbreviates(arg.split("=", 1)[0], FLAG, FLAG_FLOOR) for arg in args)


def config_sets(args: list[str]) -> bool:
    """`pip config set <section>.break-system-packages <truthy value>`."""
    at = next((i for i, arg in enumerate(args) if arg == "set"), None)
    if at is None or not (key := args[at + 1 : at + 2]) or not SETTING.search(key[0]):
        return False
    return (args[at + 2 : at + 3] or [""])[0].lower() not in FALSE


def pip_conf(path: str) -> bool:
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower() in ("pip.conf", "pip.ini")


def judge_pip(cmd: Cmd) -> str | None:
    """Why a pip, python -m pip or uv pip command is refused, or None."""
    found = pip_args(cmd)
    if found is None:
        return None
    uv, args = found
    sub = (positionals(args, UV_VALUES if uv else PIP_VALUES) or [""])[0]
    if sub == "config":
        return "this sets break-system-packages in pip's configuration" if config_sets(args) else None
    if sub not in CHANGES or "--dry-run" in args:
        return None
    if sets_flag(args):
        return f"{FLAG} was given"
    return "pip is run as root, straight into the system Python" if cmd.env.get(MARK) and not uv else None


def judge(cmd: Cmd, raw: str) -> str | None:
    """Why this command is refused, or None."""
    for name in SETTINGS:
        if cmd.env.get(name, "0").lower() not in FALSE:
            return f"{name} is set, which turns the override on for every pip run after it"
    if writes_files(cmd, pip_conf) and any(m.group(1).lower() not in FALSE for m in SETTING.finditer(raw)):
        return "this writes break-system-packages into a pip configuration file"
    return judge_pip(cmd)


def check(raw: str) -> str | None:
    """The refusal message for a command line, or None."""
    marked = ELEVATOR.sub(rf"{MARK}=1 \1", raw)
    for cmd in commands(f"{marked}\n:"):  # the trailing no-op carries what the line exports
        if why := judge(cmd, raw):
            return WHY.format(why=why)
    return None


def run(argv: list[str]) -> int:
    """Exit 1 blocks, 2 reports a guard fault (never a verdict), 0 allows."""
    if FAULT is not None:
        print(
            f"block-pip-system-override: internal error ({type(FAULT).__name__}); command not checked", file=sys.stderr
        )
        return FAULTED
    try:
        message = check(os.environ.get("CHOCK_RAW_COMMAND") or shlex.join(argv))
    except Exception as exc:  # noqa: BLE001 -- a guard fault must not look like a block
        print(f"block-pip-system-override: internal error ({type(exc).__name__}); command not checked", file=sys.stderr)
        return FAULTED
    if message:
        print(f"BLOCKED: {message}", file=sys.stderr)
    return BLOCK if message else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
