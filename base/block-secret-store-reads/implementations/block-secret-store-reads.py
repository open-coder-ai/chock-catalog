#!/bin/sh
# fmt: off
"exec" "$(command -v python3 || command -v python)" "$0" "$@"
# fmt: on
# Refuse a shell command that reads a credential store or prints a token; ask before an environment dump.
# Exit 1 refuses, exit 3 asks (the first line printed is the prompt), exit 0 stays silent.
# Friction, not a boundary: scripts, variables the parser cannot see and indirect reads are out of reach.

from __future__ import annotations

import codecs
import os
import re
import shlex
import sys
import warnings
from collections.abc import Iterator
from itertools import takewhile

FAULT: ImportError | None = None
try:
    import secret_metadata as metadata
    import secret_paths as store
    import secret_printers as printers
    import secret_readers as readers
    from chock_shellparse import Cmd, commands, flags_of, git_parts, judged, operands, reading
except ImportError as exc:  # a missing shared module is a fault, never a verdict; run() reports it
    FAULT = exc

BLOCK, ASK = 1, 3
Verdict = tuple[int, str] | None
FIND_EXEC = frozenset(("-exec", "-execdir", "-ok", "-okdir"))
FIND_NAMES = frozenset(("-name", "-iname"))
MAX_DEPTH = 16
DEEP = "\0too-deep"
ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.)*)'|\$\"((?:[^\"\\]|\\.)*)\"")


def refuse(what: str) -> Verdict:
    return BLOCK, (
        f"BLOCKED: {what} would put a credential into the agent's context. Ask the person for the one value "
        "you need, or have them run the command themselves."
    )


def refuse_metadata(what: str) -> Verdict:
    return BLOCK, (
        f"BLOCKED: a request to {what} can return cloud credentials into the agent's context. Use the cloud "
        "CLI or SDK, which reads them without printing them; read only the region or instance id from the "
        "metadata paths left open (for example /latest/meta-data/placement/region); or ask the person for the "
        "one value you need."
    )


def confirm(what: str) -> Verdict:
    return ASK, f"CONFIRM: {what} prints every secret it holds. Name the one variable you need, or confirm the dump."


def verdict(found: store.Hit) -> Verdict:
    label, action = found
    return confirm(label) if action == "ask" else refuse(f"reading {label}")


def printed(found: tuple[str, str] | None) -> Verdict:
    """The verdict for a command the printer table names, as (what, block or ask)."""
    if not found:
        return None
    what, action = found
    if action == "ask":
        return ASK, (
            f"CONFIRM: {what} can print credentials into the agent's context. Ask the person for the one value "
            "you need, or confirm the run."
        )
    return BLOCK, f"BLOCKED: {what} prints a credential into the agent's context. Ask the person to run it themselves."


def decode(match: re.Match[str]) -> str:
    """`$'a\\x2eb'` as the shell reads it (escapes decoded), `$"text"` as plain text, both re-quoted."""
    ansi, plain = match.group(1), match.group(2)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        text = codecs.decode(ansi, "unicode_escape", "ignore") if ansi is not None else plain
    return shlex.quote(text)


class Guard:
    """Judges commands in order, following `cd` so relative paths resolve where the shell would."""

    def __init__(self, table: store.Table, endpoints: metadata.Table) -> None:
        self.table = table
        self.endpoints = endpoints
        self.cwd: tuple[str, ...] | None = None

    def path_hit(self, path: str, cmd: Cmd, *, walk: bool = False) -> store.Hit | None:
        words = store.braces(path)
        if words is None:
            return "a path with a brace list too large to judge", "block"
        for word in words:
            found = store.find(store.resolve(word, cmd.env, self.cwd), self.table, walk=walk)
            if found and any(char in word for char in "*?["):
                return f"{found[0]}, matched by a pattern (name the file you need),", found[1]
            if found:
                return found
        return None

    def first(self, paths: list[str], cmd: Cmd, *, walk: bool = False) -> store.Hit | None:
        return next(filter(None, (self.path_hit(path, cmd, walk=walk) for path in paths)), None)

    def walks(self, cmd: Cmd) -> bool:
        walks = self.table.recursive.get(cmd.name)
        if walks is None and self.table.readers.get(cmd.name) == "ps-sources":
            return readers.ps_walks(cmd)
        return walks is True or bool(walks and flags_of(cmd.args) & set(walks))

    def reads(self, cmd: Cmd) -> store.Hit | None:
        """A redirect or a reader's operand that is a store; a verb that walks trees also matches a parent dir."""
        mode = self.table.readers.get(cmd.name)
        paths = readers.candidates(cmd, mode) if mode else []
        walk = self.walks(cmd)
        paths = paths or (["."] if walk and mode else [])
        dotskip = self.table.dotskip.get(cmd.name)
        if dotskip is not None and not flags_of(cmd.args) & set(dotskip):
            paths = [p for p in paths if store.resolve(p, cmd.env, self.cwd) != ("~",)]
        return self.first(cmd.reads, cmd) or self.first(paths, cmd, walk=walk)

    def interpreter(self, name: str) -> bool:
        return name.rstrip("0123456789.") in self.table.interpreters

    def script(self, cmd: Cmd) -> store.Hit | None:
        """A store named in an interpreter's code or script operand, a heredoc fed to one, or a sed or awk program."""
        if self.interpreter(cmd.name):
            return store.scan_text("\n".join([readers.program_text(cmd), cmd.doc]), cmd.env, self.table, strict=False)
        if self.table.readers.get(cmd.name) == "program-first":
            return store.scan_text(readers.program(cmd), cmd.env, self.table, strict=True)
        return None

    def git(self, cmd: Cmd) -> store.Hit | None:
        """`git diff --no-index A B` and `git config --file F` read arbitrary files."""
        sub, _, rest = git_parts(cmd.args)
        if cmd.name != "git" or sub not in ("diff", "config"):
            return None
        files = operands(rest) if sub == "diff" and "--no-index" in rest else readers.values(rest, ("--file", "-f"))
        return self.first(files, cmd)

    def find_exec(self, cmd: Cmd) -> store.Hit | None:
        """`find ~/.ssh -exec cat {} ;` reads everything under the start paths, `find . -name .env -exec ...` the file."""
        runs = [cmd.args[i + 1].rsplit("/", 1)[-1] for i, arg in enumerate(cmd.args[:-1]) if arg in FIND_EXEC]
        wide = {*self.table.readers, *printers.SHELLS}
        if cmd.name != "find" or not any(run in wide or self.interpreter(run) for run in runs):
            return None
        roots = list(takewhile(lambda arg: arg[:1] not in ("-", "(", "!"), cmd.args)) or ["."]
        names = readers.values(cmd.args, tuple(FIND_NAMES))
        return self.first(roots, cmd, walk=True) or next(
            filter(None, (store.find_name(n, self.table) for n in names)), None
        )

    def chdir(self, cmd: Cmd) -> None:
        """Follow `cd`; a target that resolves to nothing (`cd ..` above a relative cwd) leaves the cwd unknown."""
        there = store.resolve((operands(cmd.args) or ["~"])[0], cmd.env, self.cwd)
        if "-" not in cmd.args:
            self.cwd = there if there and not there[0].startswith("$") else None

    def judge_all(self, raw: str) -> Verdict:
        return strongest([self.judge(cmd) for cmd in flatten(commands(raw))])

    def judge(self, cmd: Cmd) -> Verdict:
        if cmd.name == DEEP:
            return refuse("a command nested too deeply to judge")
        if cmd.name in ("cd", "pushd"):
            self.chdir(cmd)
            return None
        if what := metadata.request(cmd, self.endpoints, interpreter=self.interpreter(cmd.name)):
            return refuse_metadata(what)
        if found := self.reads(cmd) or self.script(cmd) or self.git(cmd) or self.find_exec(cmd):
            return verdict(found)
        return printed(printers.printer(cmd, self.table.printers))


def flatten(cmds: list[Cmd], depth: int = 0) -> Iterator[Cmd]:
    """Each command, then what a heredoc, or a shell the parser left wrapped (it unwraps four deep), runs."""
    for cmd in cmds:
        yield cmd
        inner = cmd.doc if cmd.name in printers.SHELLS else ""
        inner = inner or printers.body(cmd.name, cmd.args)
        if inner and depth >= MAX_DEPTH:
            yield Cmd(DEEP, [], {}, [], [], "")
        elif inner:
            yield from flatten(commands(inner), depth + 1)


def strongest(found: list[Verdict]) -> Verdict:
    """A block beats an ask; the first of each kind wins."""
    return next((v for v in found if v and v[0] == BLOCK), None) or next(filter(None, found), None)


def check(raw: str) -> Verdict:
    return judged(lambda: _judge_line(raw))


def _judge_line(raw: str) -> Verdict:
    """The verdict for a command line, read as written, with backslash paths read as slashes (Windows) and with
    `$'..'` quoting decoded; each `$(...)` and backtick body is judged as a command line of its own."""
    table, endpoints = store.load(), metadata.load()
    texts = dict.fromkeys((raw, raw.replace("\\", "/"), ANSI_C.sub(decode, raw)))
    if any(map(printers.too_deep, texts)):
        raise RecursionError
    found = []
    for text in texts:
        guard = Guard(table, endpoints)
        with reading(apart=text == raw):  # a rewritten line is not searched for what runs apart
            found += [guard.judge_all(line) for line in dict.fromkeys((text, *printers.substitutions(text)))]
    return strongest([*found, confirm(printers.DUMP) if printers.dump(raw) else None])


def run(argv: list[str]) -> int:
    """Exit 1 blocks, 3 asks, 2 reports a guard fault (never a verdict), 0 allows."""
    if FAULT is not None:
        print(
            f"block-secret-store-reads: internal error ({type(FAULT).__name__}); command not checked", file=sys.stderr
        )
        return 2
    try:
        result = check(os.environ.get("CHOCK_RAW_COMMAND") or shlex.join(argv))
    except RecursionError:  # nesting built to outlast the hook is refused, never passed over as a fault
        result = refuse("a command nested too deeply to judge")
    except Exception as exc:  # noqa: BLE001 -- a guard fault must not look like a block
        print(f"block-secret-store-reads: internal error ({type(exc).__name__}); command not checked", file=sys.stderr)
        return 2
    if result:
        print(result[1], file=sys.stderr)
    return result[0] if result else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
