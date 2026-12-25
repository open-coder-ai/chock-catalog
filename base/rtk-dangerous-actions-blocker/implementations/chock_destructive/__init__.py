"""Destructive-command verdicts from one table, shared byte for byte by block-destructive-commands and rtk."""

import os
import re
import shlex
from collections.abc import Callable

from chock_shellparse import POWERSHELL_REMOVERS, Cmd, commands, judged, positionals, reading

from .data import wipes
from .files import HOST_RULES, keys, mkfs, powershell_remove
from .infra import DOCKER_VALUES, KUBECTL_VALUES, RAW_RULES, RULES
from .scratch import relaxed
from .table import ASK, BLOCK, TABLE, TABLE_VERSION
from .unheld import uncopied
from .vcs import git

__all__ = ["ASK", "BLOCK", "TABLE", "TABLE_VERSION", "Extra", "Verdict", "check", "raw_command"]

Verdict = tuple[int, str] | None
#: A policy's own rows, given (command, inside a container exec); judged beside the table's.
Extra = Callable[[Cmd, bool], Verdict]
_SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "ash"))
_EXEC_VALUES = frozenset(("-e", "-u", "-w", "--env", "--user", "--workdir", "--env-file"))


def _verdict(hit: tuple[str, str] | None) -> Verdict:
    if hit is None:
        return None
    row = TABLE[hit[0]]
    return row.verdict, ("BLOCKED: " if row.verdict == BLOCK else "CONFIRM: ") + row.text.format(hit[1])


def _host(cmd: Cmd, raw: str, *, first: bool) -> tuple[str, str] | None:
    """Rows about paths on this machine; a container exec's paths are the container's, so they are skipped there."""
    rule = HOST_RULES.get(cmd.name) or (mkfs if cmd.name.startswith("mkfs.") else None)
    removal = powershell_remove(cmd) if cmd.name in POWERSHELL_REMOVERS else None
    return keys(cmd, raw) or removal or (rule(relaxed(cmd, raw, first=first)) if rule else None)


def judge(cmd: Cmd, raw: str, *, container: bool, first: bool) -> Verdict:
    """One simple command's verdict from the table, or None; git is not asked here."""
    hit = None if container else _host(cmd, raw, first=first)
    if hit is None and cmd.name == "git":
        hit = git(cmd)
    if hit is None and cmd.name in RULES:
        hit = RULES[cmd.name](cmd)
    if hit is None and cmd.name in RAW_RULES:
        hit = RAW_RULES[cmd.name](cmd, raw)
    return _verdict(hit or wipes(cmd))


def inner_command(cmd: Cmd) -> list[str]:
    """The words of the command a `docker exec` or `kubectl exec` runs inside its container, or []."""
    if cmd.name == "kubectl" and positionals(cmd.args, KUBECTL_VALUES)[:1] == ["exec"] and "--" in cmd.args:
        return cmd.args[cmd.args.index("--") + 1 :]
    if cmd.name != "docker" or positionals(cmd.args, DOCKER_VALUES)[:1] != ["exec"]:
        return []
    words, skip, named = [], False, False
    for arg in cmd.args[cmd.args.index("exec") + 1 :]:
        if named:
            words.append(arg)
        elif skip:
            skip = False
        elif arg.startswith("-"):
            skip = arg in _EXEC_VALUES
        else:
            named = True
    return words


def judge_all(cmds: list[Cmd], raw: str, *, at: str, extra: Extra | None, host: list[Cmd]) -> Verdict:
    """A block wins over an ask; the first ask wins over the rest. `at` is "line", "script" or "container";
    commands on this machine are added to `host`."""
    asked: Verdict = None
    container = at == "container"
    lead = next((c for c in cmds if c.name not in ("cd", "set")), None) if at == "line" else None
    for cmd in cmds:
        words = inner_command(cmd)
        inner = judge_all(commands(shlex.join(words)), raw, at="container", extra=extra, host=host) if words else None
        body = cmd.doc if cmd.name in _SHELLS else ""
        nested = "container" if container else "script"
        script = judge_all(commands(body), raw, at=nested, extra=extra, host=host) if body else None
        own = extra(cmd, container) if extra else None
        if not container:
            host.append(cmd)
        for verdict in (own, judge(cmd, raw, container=container, first=cmd is lead), inner, script):
            if verdict and verdict[0] == BLOCK:
                return verdict
            asked = asked or verdict
    return asked


def unreadable(raw: str) -> bool:
    """The engine could not split the command (CHOCK_ARGV_FALLBACK=1), or shlex cannot here either."""
    try:
        shlex.split(raw)
    except ValueError:
        return True
    return os.environ.get("CHOCK_ARGV_FALLBACK") == "1"


def raw_command(argv: list[str]) -> str:
    """CHOCK_RAW_COMMAND, else argv: re-joined as typed under the fallback (its words still hold their quotes)."""
    if raw := os.environ.get("CHOCK_RAW_COMMAND"):
        return raw
    return " ".join(argv) if os.environ.get("CHOCK_ARGV_FALLBACK") == "1" else shlex.join(argv)


def check(raw: str, extra: Extra | None = None) -> Verdict:
    return judged(lambda: _judge_line(raw, extra))


def _judge_line(raw: str, extra: Extra | None) -> Verdict:
    """The verdict for a command line. One that cannot be split is also read with every quote and backslash removed,
    and replaced by a space, and the strictest reading wins: a command whose quoting is unknown is never let through
    on one guess."""
    quote = re.compile(r"[\"'\\]")
    readings = [raw, quote.sub("", raw), quote.sub(" ", raw)] if unreadable(raw) else [raw]
    host: list[Cmd] = []
    found = []
    for t in readings:
        with reading(apart=t == raw):  # a line with its quotes gone would read text as commands
            found.append(judge_all(commands(t), t, at="line", extra=extra, host=host))
    # git is asked only once every rule of the whole line has been judged, and only when none of them spoke.
    spoken = next((v for v in found if v and v[0] == BLOCK), None) or next((v for v in found if v), None)
    return spoken or _verdict(uncopied(host))
