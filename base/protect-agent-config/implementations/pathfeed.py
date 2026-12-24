"""What a line hands another command: a producer's script text, and the command `xargs` or `parallel` runs (stdlib only)."""

from __future__ import annotations

import re
import shlex
from collections import deque
from typing import NamedTuple

from chock_shellparse.parse import _ASSIGN, Cmd, _base
from chock_shellparse.wrappers import WRAPPERS, unwrap
from pathescape import decode
from pathfile import option_values

_PARALLEL_VALUED = frozenset(
    ("-j", "--jobs", "-n", "-N", "-a", "--arg-file", "-I", "--delay", "-S", "-P", "--max-procs", "--timeout", "--joblog")
)

_DIRECTIVE = re.compile(r"%(?:%|[-+ #0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?[A-Za-z])")
_ECHO_FLAGS = re.compile(r"-[neE]+")
_ECHO_ESCAPES = re.compile(r"-[nE]*e[neE]*")
# A string that can hold a command: a bare word cannot write anything.
_SCRIPTLIKE = re.compile(r"[\s;&|<>$()`]")


def render(fmt: str, args: list[str]) -> tuple[str, bool]:
    """What `printf FORMAT ARGS` prints (the format applied over again while arguments are left), and whether every escape was known."""
    out: list[str] = []
    queue = deque(args)
    sure = True
    while True:
        used, at = False, 0
        for found in _DIRECTIVE.finditer(fmt):
            piece = decode(fmt[at : found.start()], "fmt")
            out.append(piece.text)
            sure &= piece.known
            at = found.end()
            if found[0] == "%%":
                out.append("%")
                continue
            used = True
            arg = queue.popleft() if queue else ""
            if not found[0].endswith("b"):
                out.append(arg)
                continue
            piece = decode(arg, "b")
            out.append(piece.text)
            sure &= piece.known
            if piece.stop:  # `\c` in a `%b` argument ends all output
                return "".join(out), sure
        piece = decode(fmt[at:], "fmt")
        out.append(piece.text)
        sure &= piece.known
        if not (used and queue):
            return "".join(out), sure


def _echoed(text: str) -> tuple[list[str], bool]:
    """The texts `echo -e` can print: bash reads an octal escape only as a zero and up to three digits, other shells' echo any `NNN` too."""
    strict, loose = decode(text, "echo"), decode(text, "b")
    return list(
        dict.fromkeys([text, strict.text, loose.text])
    ), strict.known and loose.known and strict.text == loose.text


def shown(cmd: Cmd, docs: dict[str, str]) -> tuple[list[str], bool]:
    """The text one producer prints, and whether that is exactly the script: literal words, nothing else in the command."""
    if cmd.name == "cat":
        named = [a for a in cmd.args if not a.startswith("-")]
        return [docs[r] for r in cmd.reads if r in docs], bool(cmd.reads) and not named and all(
            r in docs for r in cmd.reads
        )
    exact = not (cmd.writes or any("$" in a or "`" in a for a in cmd.args))
    if cmd.name == "printf":
        words = cmd.args[cmd.args[:1] == ["--"] :]
        if words[:1] == ["-v"]:
            return [], exact  # `printf -v x ...` assigns; it prints nothing
        if not words:
            return [], exact
        text, sure = render(words[0], words[1:])
        return [text], exact and sure
    words = [a for a in cmd.args if not _ECHO_FLAGS.fullmatch(a)]
    text = " ".join(words)
    if not any(_ECHO_ESCAPES.fullmatch(a) for a in cmd.args):
        return [text], exact
    found, sure = _echoed(text)
    return found, exact and sure


class Fed(NamedTuple):
    """What `xargs` or `parallel` runs: the command, the text a name replaces (empty: appended), and the names' sources."""

    inner: list[str]
    mark: str
    files: list[str]
    names: list[str]
    scripted: bool = False  # `parallel` hands its words to a shell, which reads them again

    def line(self, name: str) -> str:
        """The command run for one name."""
        given = shlex.quote(name) if self.scripted else name
        words = [a.replace(self.mark, given) for a in self.inner] if self.mark else [*self.inner, given]
        return " ".join(words) if self.scripted else shlex.join(words)


def _parallel(rest: list[str]) -> Fed:
    """`parallel [options] COMMAND ::: NAMES :::: FILES`; with no command, each name is one."""
    at, files = 0, []
    while at < len(rest) and rest[at].startswith("-"):
        if rest[at] in ("-a", "--arg-file"):
            files += rest[at + 1 : at + 2]
        at += 2 if rest[at] in _PARALLEL_VALUED else 1
    inner, names, into = [], [], None
    for word in rest[at:]:
        if word in (":::", ":::+", "::::", "::::+"):
            into = files if word.startswith("::::") else names
        else:
            (inner if into is None else into).append(word)
    return Fed(inner, "{}" if any("{}" in word for word in inner) else "", files, names, scripted=True)


def fed_command(words: list[str]) -> Fed | None:
    """What `xargs` or `parallel` runs, or None."""
    rest = list(words)
    while rest and (_ASSIGN.match(rest[0]) or (_base(rest[0]) in WRAPPERS and _base(rest[0]) != "xargs")):
        rest = rest[1:] if _ASSIGN.match(rest[0]) else unwrap(_base(rest[0]), rest[1:])[0]
    if rest and _base(rest[0]) == "parallel":
        return _parallel(rest[1:])
    if not rest or _base(rest[0]) != "xargs":
        return None
    # `--replace` takes its text only after `=`, and BSD's `-J` is read as `-I`: the shared reader knows neither.
    given = [{"--replace": "--replace={}", "-J": "-I"}.get(word, word) for word in rest[1:]]
    inner = unwrap("xargs", given)[0]
    options = given[: len(given) - len(inner)]
    mark = ""
    for at, word in enumerate(options):
        if word == "-I":
            mark = (options[at + 1 : at + 2] or ["{}"])[0]
        elif word.startswith(("-I", "-J")):
            mark = word[2:]
        elif word == "-i":
            mark = "{}"
        elif word.startswith(("-i", "--replace=")):
            mark = word.split("=", 1)[1] if "=" in word else word[2:]
    return Fed(inner, mark, option_values(options, "a", ("--arg-file",)), [])


def strings(cmds: list[Cmd], docs: dict[str, str]) -> list[str]:
    """Every literal string of a producer the line does not reduce to one `echo` or `printf`: the words of each command and each here-document."""
    found = [*(a for c in cmds for a in c.args), *(docs[r] for c in cmds for r in c.reads if r in docs)]
    return [s for s in found if _SCRIPTLIKE.search(s)]
