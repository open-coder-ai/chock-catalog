"""What a command line runs apart from itself: substitutions, trap actions, coprocs (stdlib only; shared byte for byte by the guards).

Everything here is added to what parse.py reads, never taken from it.
"""

import os
import re
from collections.abc import Callable
from functools import lru_cache, reduce
from itertools import accumulate
from typing import NamedTuple

from . import parse
from .apart import STATE
from .parse import Cmd, _Clause, _Scan

# A word up to its next double quote: a `${...}` of one piece, plain text, an escaped or a single-quoted one.
_PLAIN = re.compile(r"""(?:\$\{[^\s{}'"`$;&|<>\\]*\}|[^\s;&|()<>'"\\`]|\\.|'[^']*')+""", re.DOTALL)
_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"', re.DOTALL)  # a double-quoted string that holds no substitution
_STOPS = re.compile(r"""\\.|\$\(|`|\"""", re.DOTALL)
_BACKTICKS = re.compile(r"`((?:[^`\\]|\\.)*)`", re.DOTALL)
_UNESCAPE = {'"': re.compile(r'\\([$`\\"])'), "": re.compile(r"\\([$`\\])")}
_BEFORE_CASE = parse._ARITH_AFTER | {"time", "-p"}
# Characters one line's nested reading may scan, over all its levels; past it, what is left is split crudely.
_PER_CHAR, _FLOOR = 8, 4096
# PowerShell has no here-documents, and `\$(` or an escaped `$(` stays text when its separators are rewritten.
_PS_TEXT = (("<<\\", "<<''"), ("\\$(", "/$ ("), ("`$(", "$ ("), ("\\", "/"), ("`", ""))

# The index past the `)` closing the substitution whose text starts at the given index, or None.
Closing = Callable[[str, int], "int | None"]


class Crude(str):
    """The content of a quoted string or body whose substitutions could not be read: to be split crudely."""


def is_text_end(word: str) -> bool:
    """Whether a here-document with this end word, as written, is text: any quote or backslash in it."""
    return not set(word).isdisjoint("'\"\\")


def _arithmetic(script: str) -> bool:
    """`$((...))`: the `(` that opens the script closes at its very end."""
    depths = accumulate((char == "(") - (char == ")") for char in script)
    return script[:1] == "(" and next((at for at, depth in enumerate(depths) if not depth), -1) == len(script) - 1


def _expansions(text: str, at: int, stop: str, closing: Closing) -> tuple[int, list[str]] | None:
    """(index past `stop`, the scripts bash runs up to there), reading quoted text (`stop` is `"`) or a here-document.

    None when a substitution or the quoted text never ends.
    """
    found: list[str] = []
    while match := _STOPS.search(text, at):
        mark, at = match.group(), match.end()
        if mark == stop:
            return at, found
        if mark == "`":
            body = _BACKTICKS.match(text, match.start())
            if body is None:
                return None
            found.append(_UNESCAPE[stop].sub(r"\1", body[1]))
            at = body.end()
        elif mark == "$(":
            past = closing(text, at)
            if past is None:
                return None
            script = text[at : past - 1]
            if not _arithmetic(script):  # arithmetic is no command, but a substitution inside it is
                found.append(script)
                at = past
    return None if stop else (len(text), found)


def _read_word(text: str, at: int, closing: Closing | None) -> tuple[int, list[str]] | None:
    """(index past the shell word starting at `at`, the scripts in its double quotes), or None when none can be read."""
    start, found = at, []
    while at < len(text):
        if plain := _PLAIN.match(text, at):
            at = plain.end()
        elif text[at] == '"' and closing:
            quoted = _expansions(text, at + 1, '"', closing)
            if quoted is None:
                return None
            at = quoted[0]
            found += quoted[1]
        elif string := _STRING.match(text, at):
            at = string.end()
            found += [Crude(string[1])] if "$(" in string[1] or "`" in string[1] else []
        else:
            break
    return (at, found) if at > start else None


class _Word(NamedTuple):
    """A word token that reaches past a substitution's own quotes, with the parts of a match the scanner asks for."""

    raw: str
    stop: int
    lastgroup: str = "word"

    def group(self) -> str:
        return self.raw

    def end(self) -> int:
        return self.stop


class _Apart(_Scan):
    """The same scanner, also noting on each clause the scripts bash runs apart from it (`subs`).

    With `nest` it reads the inside of a substitution, from `pos` to the `)` that closes it.
    """

    def __init__(self, text: str, pos: int = 0, nest: int = 0, budget: list[int] | None = None) -> None:
        super().__init__(text)
        self.pos, self.nest = pos, nest
        self.budget = budget or [_PER_CHAR * len(text) + _FLOOR]
        self.parens, self.cases, self.ticked, self.closed_at = 0, 0, 0, 0
        self.raw, self.mark, self.pending, self.ends = "", "", [], []

    def _match(self, at: int) -> "re.Match[str] | _Word | None":
        match = super()._match(at)
        if match and match.lastgroup != "word":
            return match
        # A word with a substitution that does not close is read as written: each string ends at its next quote.
        read = _read_word(self.text, at, self._closing) or _read_word(self.text, at, None)
        if not read:
            return match
        self.raw = self.text[at : read[0]]
        self.pending += read[1]
        return _Word(self.raw, read[0])

    def _closing(self, text: str, start: int) -> int | None:
        if self.nest >= parse._DEPTH or self.budget[0] <= 0:
            return None
        nested = _Apart(text, start, self.nest + 1, self.budget)
        nested.run()
        self.budget[0] -= (nested.closed_at or len(text)) - start
        return nested.closed_at or None

    def _word(self, text: str) -> None:
        op = self.redir
        super()._word(text)
        if op in ("<<", "<<-"):
            self.ends.append(is_text_end(self.raw))

    def _paren(self, paren: str) -> None:
        super()._paren(paren)
        self.mark = paren
        if paren == "`" and self.pos > self.ticked:  # this one opens: an escaped script inside is read once unescaped
            body = _BACKTICKS.match(self.text, self.pos - 1)
            self.ticked = body.end() if body else self.pos
            script = _UNESCAPE[""].sub(r"\1", body[1]) if body else ""
            self.pending += [script] if body and script != body[1] else []

    def _end(self) -> None:
        clause = self.cur
        first = next((w for w in clause.words if w not in _BEFORE_CASE), "")
        self.cases = max(self.cases + (first == "case") - (first == "esac"), 0)
        held = len(self.done)
        super()._end()
        clause.kept = len(self.done) > held
        if self.pending:
            self._keep(clause, self.pending)
            self.pending = []
        mark, self.mark = self.mark, ""
        if self.nest and self._closes(mark):
            self.closed_at, self.pos = self.pos, len(self.text)

    def _closes(self, mark: str) -> bool:
        """At the `)` that ends this substitution: not a `case` pattern's, not a subshell's."""
        if mark == "(":
            self.parens += 1
        elif mark == ")" and self.parens:
            self.parens -= 1
        else:
            return mark == ")" and not self.cases
        return False

    def _keep(self, clause: _Clause, scripts: list[str]) -> None:
        clause.subs = getattr(clause, "subs", [])
        clause.subs += scripts
        if not getattr(clause, "kept", False):  # noted on the clause: searching `done` for it each time grows too fast
            clause.kept = True
            self.done.append(clause)

    def _bodies(self) -> None:
        waiting, self.docs = self.docs, []
        for doc in waiting:
            start, literal = self.pos, self.ends.pop(0) if self.ends else True
            self.docs = [doc]
            super()._bodies()
            delim, _, clause = doc
            unended = self.nest and self.pos >= len(self.text)  # bash ends it at `EOF)` too
            if unended and (end := re.compile(rf"^\t*{re.escape(delim)}(?=\))", re.MULTILINE).search(self.text, start)):
                clause.doc, self.pos = self.text[start : end.start()], end.end()
            if not literal:
                found = _expansions(clause.doc, 0, "", self._closing)
                if scripts := [Crude(clause.doc)] if found is None else found[1]:
                    self._keep(clause, scripts)


def substitutions(body: str) -> list[str]:
    """The scripts bash runs from an unquoted here-document's body; all of it when it cannot be read to the end."""
    found = _expansions(body, 0, "", _Apart(body, len(body))._closing)
    scripts = [body] if found is None else found[1]
    if STATE["on"]:
        return scripts
    STATE["met"] = STATE["met"] or bool(scripts)
    return []


def _trap_action(name: str, args: list[str]) -> str | None:
    """The action a `trap` sets, when it is plain text all through; else None."""
    rest = args[parse.script_at(args, options=False) :]  # one word alone, `-`, `''` or an option sets no action
    plain = name == "trap" and len(rest) > 1 and not rest[0].startswith("-") and set(rest[0]).isdisjoint("$`")
    return rest[0] if plain else None


def _ran(script: str, env: dict[str, str], *, ps: bool, depth: int, budget: list[int]) -> list[Cmd]:
    """A script apart from the line: its commands, then what it leaves bound; split crudely if too deep or unread."""
    if depth < parse._DEPTH and budget[0] > 0 and not isinstance(script, Crude):
        budget[0] -= len(script)
        cmds, after = parse._parse(script, env, ps=ps, depth=depth + 1)
        cmds += _added(script, env, ps=ps, depth=depth + 1, budget=budget)
    else:
        cmds, after = [], env
        for part in parse._crude(script):
            found, after = parse._resolve(part, after, ps=ps, depth=depth)
            cmds += found
    return cmds if after == env else [*cmds, Cmd("", [], after, [], [], "")]


def _added(text: str, env: dict[str, str], *, ps: bool, depth: int, budget: list[int]) -> list[Cmd]:
    """What the clauses of a script run apart from it, each with the values bound where it stands."""
    out: list[Cmd] = []
    for clause in _Apart(text, budget=budget).run() or []:
        for script in getattr(clause, "subs", []):
            out += _ran(script, env, ps=ps, depth=depth, budget=budget)
        words, local, _ = parse._unwrapped(clause.words, env)
        cmds, env = parse._resolve(clause, env, ps=ps, depth=depth)
        for cmd in cmds:
            if cmd.name == "coproc":
                out += parse._resolve(_Clause(words=cmd.args), cmd.env, ps=ps, depth=depth)[0]
            elif action := _trap_action(cmd.name, cmd.args):
                out += _ran(action, cmd.env, ps=ps, depth=depth, budget=budget)
        name = parse._base(words[0]) if words else ""
        script = parse._inner(name, words[1:])
        if script is not None and depth < parse._DEPTH:
            out += _added(script, local, ps=ps or name in parse._PS_SHELLS, depth=depth + 1, budget=budget)
    return out


@lru_cache(maxsize=256)  # a guard reads one line through several views and helpers
def _found(raw: str, tool: str) -> tuple[Cmd, ...]:  # noqa: ARG001 -- `tool` decides how the line is read
    ps = parse.is_powershell(raw)
    text = reduce(lambda t, pair: t.replace(*pair), _PS_TEXT, raw) if ps else raw
    return tuple(_added(text, {}, ps=ps, depth=0, budget=[_PER_CHAR * len(text) + _FLOOR]))


def added(raw: str) -> list[Cmd]:
    """The commands a line, as written, runs apart from itself, which the reading of the line alone does not show."""
    found = _found(raw, os.environ.get("CHOCK_TOOL", "").lower())
    if STATE["on"]:
        return [Cmd(c.name, list(c.args), dict(c.env), list(c.writes), list(c.reads), c.doc) for c in found]
    STATE["met"] = STATE["met"] or bool(found)
    return []


def commands(raw: str) -> list[Cmd]:
    """Every command of the line as parse.py reads it, unchanged, then those it runs apart from itself."""
    return [*parse.commands(raw), *added(raw)]
