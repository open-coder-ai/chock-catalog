"""Findings, the rule table and the value and path tests every surface shares."""

from __future__ import annotations

import bisect
import hashlib
import json
import math
import re
import time
from collections.abc import Iterator
from typing import NamedTuple

BLOCK, ASK = "block", "ask"

#: Seconds the gate spends reading one change, and entries it reads in one value; what is left is asked about.
BUDGET, ENTRY_MAX = 8.0, 5000
UNREAD = "too much to read in time, so a person looks at the rest"
_deadline = [math.inf]


class OutOfTime(Exception):  # noqa: N818 -- a stop, not a fault
    """The budget is spent, or a value holds more entries than are read."""


def start_budget() -> None:
    _deadline[0] = time.monotonic() + BUDGET


def tick() -> None:
    if time.monotonic() > _deadline[0]:
        raise OutOfTime


#: rule id -> (pack, CWE). The roadmap's ids (NP03, agent-devenv-autoexec bundle), plus those this
#: build adds: extension recommendations, agent spawn flags, MCP servers, symlinks and unparseable configs.
RULES = {
    "dev-claude-hooks": ("agent-config", 94),
    "dev-claude-env-override": ("agent-config", 94),
    "dev-mcp-autoapprove": ("agent-config", 862),
    "dev-mcp-server": ("agent-config", 829),
    "dev-cross-reference": ("agent-config", 94),
    "dev-agent-spawn": ("agent-config", 250),
    "dev-vscode-folderopen": ("vscode", 94),
    "dev-vscode-autoapprove": ("vscode", 862),
    "dev-vscode-trust-off": ("vscode", 862),
    "dev-exec-path-settings": ("vscode", 94),
    "dev-vscode-extension-recs": ("vscode", 829),
    "dev-devcontainer-init": ("devcontainer", 94),
    "dev-shell-toolchain": ("shell-toolchain", 94),
    "dev-hook-launchers": ("shell-toolchain", 94),
    "dev-gitconfig-exec": ("git", 94),
    "dev-gitattributes-filter": ("git", 94),
    "dev-gitmodules-untrusted": ("git", 22),
    "dev-symlink-escape": ("git", 59),
    "dev-unparseable": ("agent-config", 20),
}

#: Past this a value is keyed by a prefix and a digest of the whole, so a long key stays short and exact.
KEY_TEXT = 160
#: Longer than any real command line; past it no script path is looked for in a command.
MAX_COMMAND = 8192


class Finding(NamedTuple):
    rule: str
    line: int
    detail: str
    message: str
    severity: str
    #: The command and its arguments as written, shown to the person asked to approve it.
    value: str = ""


class Collector:
    """The findings of one file. `detail` is the key: where (a key path) and what (the value)."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.lines = text.split("\n")
        self.found: list[Finding] = []
        #: Each command a config makes a tool run: (where, command, line), for the cross-reference check.
        self.commands: list[tuple[str, str, int]] = []
        #: Each entry taken for chock's own wiring: (rule, where, command, line), checked against the change.
        self.wired: list[tuple[str, str, str, int]] = []
        self._breaks: list[int] | None = None

    def add(  # noqa: PLR0913 -- the finding's parts, named at every call
        self, rule: str, detail: str, message: str, *, severity: str = BLOCK, line: int | None = None, value: str = ""
    ) -> None:
        self.found.append(Finding(rule, line or 1, detail, message, severity, value))

    def line_of(self, *needles: str) -> int:
        """The first line holding the last needle after the earlier ones, 1-based; 1 when absent."""
        tick()
        if self._breaks is None:
            self._breaks = [found.start() for found in re.finditer("\n", self.text)]
        at = 0
        for needle in needles:
            found = self.text.find(needle, at)
            if found < 0:  # a JSON file holds quotes and newlines escaped
                found = self.text.find(json.dumps(needle, ensure_ascii=False)[1:-1], at)
            if found < 0:
                break
            at = found
        return bisect.bisect_left(self._breaks, at) + 1


def _bounded(text: str) -> str:
    if len(text) <= KEY_TEXT:
        return text
    return f"{text[:KEY_TEXT]}...#{hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()}"


def norm(value: object) -> str:
    """Whitespace-collapsed text; long text is a prefix plus a digest of all of it, never a bare prefix."""
    return _bounded(" ".join(str(value).split()))


def exact(command: str) -> str:
    """A command as its key holds it: every space and newline kept, escaped so two texts never share one."""
    return _bounded(json.dumps(command, ensure_ascii=False)[1:-1])


def blank_strings(text: str) -> str:
    """The text with every string's contents removed in one pass, line breaks kept so lines still line up.

    `\"\"\"...\"\"\"` and `\'\'\'...\'\'\'` span lines (TOML, Python); other quotes end at the line's end,
    and a quote left open blanks the rest of that line. Nothing inside a value can read as a comment.
    """
    out: list[str] = []
    quote = ""
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if quote:
            if char == "\n":
                out.append(char)
                quote = quote if len(quote) == len('"""') else ""
            elif char == "\\" and quote[0] == '"':
                index += text[index + 1 : index + 2] != "\n"
            elif text.startswith(quote, index):
                index += len(quote) - 1
                quote = ""
        elif char in "\"'":
            quote = char * 3 if text.startswith(char * 3, index) else char
            index += len(quote) - 1
        else:
            out.append(char)
        index += 1
    return "".join(out)


def digest(value: object) -> str:
    """A short digest of a parsed value, so a key changes whenever anything inside it does."""
    text = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def walk(value: object) -> Iterator[tuple[tuple, object]]:
    """Every leaf of a parsed JSON/TOML value with its key path; an empty container is a leaf.

    Stops the file when the time is spent or the value holds more leaves than are read.
    """
    for number, found in enumerate(_leaves(value, ())):
        if number >= ENTRY_MAX:
            raise OutOfTime
        tick()
        yield found


def _leaves(value: object, path: tuple) -> Iterator[tuple[tuple, object]]:
    if isinstance(value, dict) and value:
        for key, item in value.items():
            yield from _leaves(item, (*path, key))
    elif isinstance(value, list) and value:
        for index, item in enumerate(value):
            yield from _leaves(item, (*path, index))
    else:
        yield path, value


def trim(path: tuple) -> tuple:
    """A path without its trailing list indexes: `tasks.a.run` for `tasks.a.run.0`."""
    while path and isinstance(path[-1], int):
        path = path[:-1]
    return path


def key_of(path: tuple) -> str:
    """The last key of a path, past any list indexes."""
    kept = trim(path)
    return str(kept[-1]) if kept else ""


def dotted(path: tuple) -> str:
    """A path's names. List positions are left out, so a finding is keyed by what an entry is: inserting or
    reordering one does not make an unchanged neighbour new. Equal entries are still counted one for one."""
    return ".".join(str(part) for part in path if not isinstance(part, int)) or "<root>"


def strings(value: object) -> list[str]:
    """A command value as its strings: a string, the strings of a list, or the values of an object."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [" ".join(str(item) for item in value)] if value else []
    if isinstance(value, dict):
        return [text for item in value.values() for text in strings(item)]
    return []


#: Folders package managers and virtualenv tools create, where a configured tool path is expected.
TOOL_DIRS = frozenset({".venv", "venv", "node_modules", ".tox", ".nox", ".pixi", ".conda", ".yarn", "vendor"})
_VARIABLE_ROOT = re.compile(r"(?i)^\$\{(?:workspacefolder|workspaceroot|cwd|fileworkspacefolder|relativefile)[^}]*\}")
_SYSTEM_ROOT = re.compile(r"(?i)^(?:/|~|\$\{(?:env:|userhome|pathseparator)|\$[A-Za-z_]|%|[a-z]:[\\/]|\\\\)")


def into_repo(value: str) -> str | None:
    """`block` for a path into the repository, `ask` for one under a tool-created folder, None otherwise.

    Into the repository: `${workspaceFolder}...` or a relative path with a separator; a bare program
    name (found on PATH) and absolute or home paths are not.
    """
    text = value.strip().strip("'\"")
    if _VARIABLE_ROOT.match(text):
        rest = _VARIABLE_ROOT.sub("", text)
    elif _SYSTEM_ROOT.match(text) or not re.search(r"[\\/]", text):
        return None
    else:
        rest = text
    first = next((part for part in re.split(r"[\\/]+", rest) if part and part != "."), "")
    return ASK if first.lower() in TOOL_DIRS else BLOCK
