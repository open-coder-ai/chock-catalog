"""The line less the Python that provably only reads, so each other command on it is judged as before (stdlib only).

This reads a small part of the shell's grammar, far enough to know where each command starts and ends. A line holding
anything else (an expansion, a group, a loop, a variable set, a builtin that changes the shell) is left as it is, and
so is every line of a shell that quotes another way (PowerShell, cmd).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from chock_shellparse.parse import is_powershell
from pathopaque import READS
from pathproof import only_reads

_PYTHON = re.compile(r"(?:(?:/usr(?:/local)?)?/bin/)?python(?:3(?:\.\d+)?)?")
_FLAGS = re.compile(r"-[IEsSBuqOP]+")
_CODE = re.compile(r"-[IEsSBuqOP]*c")
_DELIMITER = re.compile(r"""[ \t]*(?:'([\w.-]+)'|"([\w.-]+)"|([\w.-]+))(?=[ \t\n;|&<>]|\Z)""")
_REDIRECT = re.compile(r"(?:\d+)?(?:>>|>\||>&|<&|>|<(?![<>]))|&>>?")
_HARMLESS = frozenset(("2>&1", "2>/dev/null"))
_SEPARATOR = re.compile(r"&&|\|\||\||;(?![;&])|\n")
_NAME = re.compile(r"[\w./+-]+|\[")
# Words that change what the shell does with a later command or with its output, or open a construct not read here.
_STATE = frozenset(
    (
        *(".", "!", "alias", "builtin", "case", "command", "coproc", "declare", "do", "done", "elif", "else", "enable"),
        *("esac", "eval", "exec", "export", "fi", "for", "function", "getopts", "hash", "if", "let", "local", "mapfile"),
        *("printf", "read", "readarray", "readonly", "select", "set", "shopt", "source", "then", "time", "trap"),
        *("typeset", "unalias", "unset", "until", "while"),
    )
)
_REFUSED = frozenset("$`(){}\\\r\0")  # unquoted, none of these is read here
_STRING = re.compile(r""" '[^']*' | "(?:\\.|[^"\\])*" """, re.VERBOSE | re.DOTALL)
_PATTERN = re.compile(r"[*?\[]")  # unquoted, the shell may put a file name where one of these stands
_LONGEST = 20_000  # characters of line: a longer one is left whole, so that reading and proving take bounded time


@dataclass
class _Doc:
    delimiter: str
    dash: bool  # `<<-`: leading tabs of each line go
    literal: bool  # a quoted delimiter: the shell expands nothing in the body


@dataclass
class _Command:
    words: list[str] = field(default_factory=list)
    spans: list[tuple[int, int]] = field(default_factory=list)
    patterns: list[bool] = field(default_factory=list)  # whether each word holds an unquoted `*`, `?` or `[`
    redirects: list[str] = field(default_factory=list)
    docs: list[str] = field(default_factory=list)
    doc_spans: list[tuple[int, int]] = field(default_factory=list)
    piped: bool = False  # its output goes into the next command


def _quoted(line: str, at: int) -> tuple[str, int] | None:
    """The text of the quoted string that starts at `at` and where it ends; None when the shell would expand it."""
    if line[at] == "'":
        end = line.find("'", at + 1)
        # fish takes `\'` inside single quotes as a quote, so a string ending in a backslash does not end there for it
        return None if end < 0 or line[end - 1] == "\\" else (line[at + 1 : end], end + 1)
    out: list[str] = []
    at += 1
    while at < len(line):
        char = line[at]
        if char == '"':
            return "".join(out), at + 1
        if char in "$`":
            return None
        if char == "\\" and line[at + 1 : at + 2] in ('"', "\\", "$", "`", "\n"):
            out.append("" if line[at + 1] == "\n" else line[at + 1])
            at += 2
            continue
        out.append(char)
        at += 1
    return None


def _word(line: str, at: int) -> tuple[str, int] | None:
    """The word that starts at `at`, as the program gets it, and where it ends."""
    out: list[str] = []
    while at < len(line) and line[at] not in " \t\n;|&<>":
        if line[at] in _REFUSED:
            return None
        if line[at] in "'\"":
            found = _quoted(line, at)
            if found is None:
                return None
            out.append(found[0])
            at = found[1]
        else:
            out.append(line[at])
            at += 1
    return "".join(out), at


class _Line:
    """The commands of a line, or `ok` False for a line this reader does not follow."""

    def __init__(self, line: str) -> None:
        self.line = line
        self.commands = [_Command()]
        self.pending: list[tuple[_Command, _Doc]] = []  # here-documents whose body follows this line
        self.ok = self.read()

    def read(self) -> bool:
        line, at = self.line, 0
        while at < len(line):
            if line[at] in " \t":
                at += 1
            elif line[at] == "#":
                end = line.find("\n", at)
                at = len(line) if end < 0 else end
            elif line.startswith("<<", at):
                at = self.document(at)
            elif found := _REDIRECT.match(line, at):
                at = self.redirect(found)
            elif found := _SEPARATOR.match(line, at):
                at = self.separate(found.group(), found.end())
            elif line[at] == "&":
                return False
            else:
                at = self.word(at)
            if at < 0:
                return False
        return not self.pending

    def word(self, at: int) -> int:
        found = _word(self.line, at)
        if found is None or found[1] == at:  # `;;`, `<>`: an operator this reader does not know, where no word starts
            return -1
        self.commands[-1].words.append(found[0])
        self.commands[-1].spans.append((at, found[1]))
        self.commands[-1].patterns.append(bool(_PATTERN.search(_STRING.sub("", self.line[at : found[1]]))))
        return found[1]

    def redirect(self, found: re.Match[str]) -> int:
        at = found.end()
        while self.line[at : at + 1] in (" ", "\t"):
            at += 1
        target = _word(self.line, at)
        if target is None or not target[0]:
            return -1
        self.commands[-1].redirects.append(found.group() + target[0])
        return target[1]

    def document(self, at: int) -> int:
        dash = self.line.startswith("<<-", at)
        found = _DELIMITER.match(self.line, at + 2 + dash)
        # `2<<E` feeds another descriptor than the one Python reads its script from
        if self.line.startswith("<<<", at) or found is None or self.line[at - 1 : at].isdigit():
            return -1
        literal = found.group(3) is None
        delimiter = found.group(1) or found.group(2) or found.group(3)
        self.pending.append((self.commands[-1], _Doc(delimiter, dash=dash, literal=literal)))
        self.commands[-1].doc_spans.append((at, found.end()))
        return found.end()

    def separate(self, separator: str, at: int) -> int:
        if separator != "\n":
            if not self.commands[-1].words:
                return -1
            self.commands[-1].piped = separator == "|"
            self.commands.append(_Command())
            return at
        for command, doc in self.pending:
            at = self.body(command, doc, at)
            if at < 0:
                return -1
        self.pending = []
        last = self.commands[-1]
        if not last.words and (last.redirects or last.doc_spans):
            return -1  # they belong to this line, not to the command the next one starts
        if self.commands[-1].words and not self.commands[-1].piped:
            self.commands.append(_Command())
        return at

    def body(self, command: _Command, doc: _Doc, at: int) -> int:
        start, lines = at, []
        while at < len(self.line):
            end = self.line.find("\n", at)
            end = len(self.line) if end < 0 else end
            text = self.line[at:end].lstrip("\t") if doc.dash else self.line[at:end]
            at = end + 1
            if text == doc.delimiter:
                body = "\n".join(lines)
                if not doc.literal and any(c in body for c in "$`\\"):
                    return -1
                command.docs.append(body)
                command.doc_spans.append((start, min(at, len(self.line))))
                return min(at, len(self.line))
            lines.append(text)
        return -1


def _follows(command: _Command) -> bool:
    """Whether a command is one this reader can leave beside the Python it takes out."""
    if not command.words:
        return not command.redirects and not command.docs
    name = command.words[0]
    return _NAME.fullmatch(name) is not None and name not in _STATE and "=" not in name


def _script(command: _Command) -> tuple[str, bool] | None:
    """The Python a command runs, when the line shows it whole, and whether words follow it."""
    words = command.words
    if not words or not _PYTHON.fullmatch(words[0]):
        return None
    at = 1
    while at < len(words) and _FLAGS.fullmatch(words[at]):
        at += 1
    if at < len(words) and _CODE.fullmatch(words[at]):
        if command.docs or at + 1 >= len(words) or any(command.patterns[: at + 2]):
            return None
        return words[at + 1], len(words) > at + 2
    if len(command.docs) != 1 or (at < len(words) and words[at] != "-"):
        return None
    return command.docs[0], len(words) > at + 1


def _seen_only(commands: list[_Command], at: int) -> bool:
    """Whether the output of a command reaches only the terminal or commands that only read."""
    if any(r not in _HARMLESS for r in commands[at].redirects):
        return False
    while commands[at].piped:
        at += 1
        reader = commands[at]
        if not reader.words or reader.words[0] not in READS or any(r not in _HARMLESS for r in reader.redirects):
            return False
    return True


def _without(line: str, commands: list[_Command]) -> str:
    """The line with each of these commands' words as `true` and its here-document gone; redirections and pipes stay."""
    cuts = sorted(
        (start, end, "true" if (start, end) == command.spans[0] else "")
        for command in commands
        for start, end in (*command.spans, *command.doc_spans)
    )
    for start, end, text in reversed(cuts):
        line = line[:start] + text + line[end:]
    return line


def _posix(line: str) -> bool:
    """Whether the shell that runs the line is known, or may be taken, to quote as POSIX does."""
    tool = os.environ.get("CHOCK_TOOL", "").lower()
    if tool == "bash":
        return True
    return tool not in ("powershell", "pwsh") and os.name == "posix" and not is_powershell(line)


def _python(line: str) -> tuple[list[_Command], list[tuple[int, str, bool]]]:
    """The commands of a line this reader follows, and each that runs Python it shows: its index, code, and argv."""
    if len(line) > _LONGEST or "python" not in line or not _posix(line):
        return [], []
    read = _Line(line)
    if not read.ok or not all(_follows(c) for c in read.commands):
        return [], []
    found = [(k, _script(c)) for k, c in enumerate(read.commands)]
    return read.commands, [(k, *script) for k, script in found if script is not None]


def lifted(line: str) -> str:
    """The line without the Python that only reads and whose output is only seen or read."""
    try:
        commands, found = _python(line)
        reads = [commands[k] for k, code, argv in found if only_reads(code, argv=argv) and _seen_only(commands, k)]
        return _without(line, reads)
    except (RecursionError, MemoryError):
        return line  # not proved: the whole line is judged


def unread(line: str) -> str | None:
    """The line without the Python that cannot be shown to only read, or None when there is none to take out.

    Python whose output the shell hands on or writes stays: the refusal may then be the shell's write, not the code's.
    """
    try:
        commands, found = _python(line)
        others = [
            commands[k] for k, code, argv in found if not only_reads(code, argv=argv) and _seen_only(commands, k)
        ]
        return _without(line, others) if others else None
    except (RecursionError, MemoryError):
        return None
