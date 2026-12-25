"""Split a shell command line into the simple commands it runs (stdlib only; shared byte for byte by the guards)."""

import os
import re
from dataclasses import dataclass, field
from functools import reduce
from typing import NamedTuple

from .expand import backticked, expansions, read_word
from .quoting import split_words
from .wrappers import PS_SHELLS, SHELLS, WIPED, WRAPPERS, unwrap
from .wrappers import inner as _inner
from .wrappers import script_at as _script_at


class Cmd(NamedTuple):
    """One simple command after wrappers are removed: program, arguments, environment, redirections, heredoc."""

    name: str
    args: list[str]
    env: dict[str, str]
    writes: list[str]
    reads: list[str]
    doc: str


@dataclass
class _Clause:
    words: list[str] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)
    reads: list[str] = field(default_factory=list)
    doc: str = ""
    subs: list[str] = field(default_factory=list)  # scripts bash runs from its quoted words and here-document


_QUOTED = r"""(?:[^\s;&|()<>'"\\`]|\\.|'[^']*'|"(?:[^"\\]|\\.)*")"""
_TOKEN = re.compile(
    r"(?P<ws>[ \t\r]+|\\\n)|(?P<nl>\n)|(?P<note>#[^\n]*)"
    r"|(?P<redir>[0-9]*(?:<<<|<<-?|>>|>&|>\||>|<&|<)|&>>?)"
    r"|(?P<end>&&|\|\||\|&|;;|[;&|()`]|(?<!\S)[{}](?!\S))",
    re.DOTALL,
)
_QUOTES = re.compile(r"""'[^']*'|"(?:[^"\\]|\\.)*"|\\.""", re.DOTALL)
_PIECE = re.compile(r"'([^']*)'|\"((?:[^\"\\]|\\.)*)\"|\\(.)|([^'\"\\]+)", re.DOTALL)
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")  # `x=`, `x+=`, `x[0]=`
# What a variable holds when the line does not show it: an array, an element, text appended to one.
_UNKNOWN = "$__subst__"
_WINPATH = re.compile(r"(?<=[\w.:~$-])\\(?=[\w.~$-])")
_POWERSHELL = re.compile(
    r"\b(?:get|set|add|out|new|remove|copy|move|rename|invoke|clear|write|select|start|import|export)-[a-z]{3,}"
    r"|\$env:|-(?:recurse|literalpath)\b",
    re.IGNORECASE,
)
_DEPTH, _SHELLS, _PS_SHELLS, script_at = 4, SHELLS, PS_SHELLS, _script_at  # the guards import these from here
_MOVES = frozenset({"cd", "pushd", "popd"})
# PowerShell has no here-documents, and `\$(` or an escaped `$(` stays text when its separators are rewritten.
_PS_TEXT = (("<<\\", "<<''"), ("\\$(", "/$ ("), ("`$(", "$ ("), ("\\", "/"), ("`", ""))
_ARITH_AFTER = frozenset({"for", "if", "elif", "while", "until", "then", "do", "else", "!", "{"})


def _unquote(word: str) -> str:
    out = []
    for single, double, escaped, plain in _PIECE.findall(word):
        out.append(single or re.sub(r'\\(["\\$`])', r"\1", double) or escaped.strip("\n") or plain)
    return "".join(out)


class _Scan:
    """Split a line into clauses, with redirections and heredocs; with `nest`, the inside of a substitution up to its `)`."""

    def __init__(self, text: str, pos: int = 0, nest: int = 0) -> None:
        self.text, self.pos, self.done, self.cur = text, pos, [], _Clause()
        self.redir, self.docs, self.arith, self.square = "", [], 0, False
        self.nest, self.parens, self.cases, self.literal, self.ticked = nest, 0, 0, False, 0

    def run(self) -> list[_Clause] | None:
        while self.pos < len(self.text):
            kind, raw, subs = self._token(self.pos)
            if not kind:
                return None
            self.pos += len(raw)
            if kind == "word":
                self.literal = not set(raw).isdisjoint("'\"\\")  # a here-document with such an end word is text
                self.cur.subs += [] if self.redir in ("<<", "<<-") else subs
                self._word(_unquote(raw))
                bare = _QUOTES.sub("", raw)  # a quoted `$[` is text, not arithmetic
                if "$[" in bare or "]" in bare:
                    self.square = bare.rfind("$[") > bare.rfind("]")
            elif kind == "redir":
                op = raw.lstrip("0123456789")
                if not (
                    op in ("<<", "<<-") and (self.arith or self.square)
                ):  # in arithmetic `<<` shifts bits; every other redirection is kept
                    self.redir = op
            elif kind in ("end", "nl") and not (raw == "(" and self._elements()):
                self._paren(raw)
                self._end()
                if self.nest and self._closes(raw):
                    return self.done
                if kind == "nl":
                    self.square = False
                    self._bodies()
        self._end()
        return None if self.nest else self.done

    def _token(self, at: int) -> tuple[str, str, list[str]]:
        """(kind, text, substitution scripts in it) of the token at `at`; no kind when none can be read."""
        if match := _TOKEN.match(self.text, at):
            return match.lastgroup, match.group(), []
        read = read_word(self.text, at, self._closing)
        return ("word", self.text[at : read[0]], read[1]) if read else ("", "", [])

    def _closing(self, text: str, start: int) -> int | None:
        """The index past the `)` that closes the substitution starting at `start`, within the depth limit."""
        if self.nest >= _DEPTH:
            return None
        nested = _Scan(text, start, self.nest + 1)
        return None if nested.run() is None else nested.pos

    def _closes(self, mark: str) -> bool:
        """At the `)` that ends this substitution: not a `case` pattern's, not a subshell's."""
        if mark == "(":
            self.parens += 1
        elif mark == ")" and self.parens:
            self.parens -= 1
        else:
            return mark == ")" and not self.cases
        return False

    def _paren(self, paren: str) -> None:
        """Track `$(( ))` and `(( ))`, where `<<` shifts bits, and read an escaped script where backticks open one."""
        if paren == "`" and self.pos > self.ticked:
            self.ticked, inside = backticked(self.text, self.pos - 1)
            self.cur.subs += inside
        elif paren == "(":
            if self.arith:
                self.arith += 1
            elif self.text[self.pos : self.pos + 1] == "(" and (
                self.text[self.pos - 2 : self.pos - 1] == "$" or set(self.cur.words) <= _ARITH_AFTER
            ):
                self.arith = 1
        elif paren == ")" and self.arith:
            self.arith -= 1

    def _elements(self) -> bool:
        """`name=(a b c)`: the elements join the assignment word, as one word, instead of the `(` ending the clause."""
        words = self.cur.words
        if not words or self.redir or self.text[self.pos - 2 : self.pos - 1] != "=" or not _ASSIGN.fullmatch(words[-1]):
            return False
        at, found, scripts = self.pos, [], []
        while at < len(self.text):
            kind, raw, subs = self._token(at)
            at, scripts = at + len(raw), scripts + subs
            if kind == "word":
                found.append(_unquote(raw))
            elif raw == ")":
                words[-1] += f"({' '.join(found)})"
                self.pos, self.cur.subs = at, self.cur.subs + scripts
                return True
            elif kind not in ("ws", "nl", "note"):
                return False
        return False

    def _word(self, text: str) -> None:
        op, self.redir = self.redir, ""
        if not op:
            self.cur.words.append(text)
        elif op in ("<<", "<<-"):
            self.docs.append((text, op == "<<-", self.cur, self.literal))
        elif op == "<":
            self.cur.reads.append(text)
        elif op[0] in ">&" and not op.endswith("&"):
            self.cur.writes.append(text)

    def _end(self) -> None:
        first = next((w for w in self.cur.words if w not in _ARITH_AFTER), "")
        self.cases = max(self.cases + (first == "case") - (first == "esac"), 0)
        if self.cur.words or self.cur.writes or self.cur.reads or self.cur.subs:
            self.done.append(self.cur)
        self.cur, self.redir = _Clause(), ""

    def _bodies(self) -> None:
        while self.docs:
            delim, strip, clause, literal = self.docs.pop(0)
            lines = self.text[self.pos :].split("\n")
            body, size = [], None
            for line in lines:
                bare = line.strip("\t\r") if strip else line.rstrip("\r")
                if bare == delim:
                    size = sum(len(each) + 1 for each in [*body, line])
                elif self.nest and delim and bare.startswith(f"{delim})"):  # bash ends it here too: `EOF)`
                    size = sum(len(each) + 1 for each in body) + line.index(delim) + len(delim)
                if size is not None:
                    break
                body.append(line)
            clause.doc = "\n".join(body)
            self.pos += sum(len(each) + 1 for each in body) if size is None else size
            if not literal:
                found = expansions(clause.doc, 0, "", self._closing)
                unread = [] if size is None else [clause.doc]  # closed but unreadable: all of it is read
                clause.subs += unread if found is None else found[1]
                if clause.subs and not any(each is clause for each in self.done):
                    self.done.append(clause)  # a here-document with no command still expands


def _crude(text: str) -> list[_Clause]:
    """Fallback when quoting does not balance: split on separators, then words; redirections are still seen."""
    found = []
    for part in re.split(r"&&|\|\||[;&|\n()`]", text):
        clause, words = _Clause(), iter(split_words(part))
        for word in words:
            redirect = re.fullmatch(r"([^<>]*)(>>|>\||>|<)(.*)", word, re.DOTALL)
            if redirect is None:
                clause.words.append(word)
                continue
            head, op, tail = redirect.groups()
            if head and not head.isdigit():
                clause.words.append(head)
            target = tail or next(words, "")
            if target:
                (clause.reads if op == "<" else clause.writes).append(target)
        if clause.words or clause.writes or clause.reads:
            found.append(clause)
    return found


def _base(word: str) -> str:
    return re.sub(r"\.exe$", "", word.replace("\\", "/").rsplit("/", 1)[-1].lower())


def substitutions(body: str) -> list[str]:
    """The scripts bash runs from an unquoted here-document's body; all of it when it cannot be read to the end."""
    found = expansions(body, 0, "", _Scan("")._closing)
    return [body] if found is None else found[1]


def _assign(env: dict[str, str], key: str, value: str) -> None:
    """Bind `key=value` in env: `x+=y` appends to a value the line shows; an array or an element makes the variable unknown."""
    name = key.rstrip("+").split("[", 1)[0]
    if value.startswith("(") or "[" in key:
        env[name] = _UNKNOWN
    elif key.endswith("+"):
        env[name] = env[name] + value if name in env else _UNKNOWN
    else:
        env[name] = value


def _resolve(clause: _Clause, env: dict[str, str], *, ps: bool, depth: int) -> tuple[list[Cmd], dict[str, str]]:
    words, local, marked = list(clause.words), dict(env), False
    while words:
        name = _base(words[0])
        if _ASSIGN.match(words[0]):
            key, _, value = words.pop(0).partition("=")
            _assign(local, key, value)
        elif name in WRAPPERS:
            skip = name == "command" and words[1:2] in (["-v"], ["-V"])
            words, wiped = ([], False) if skip else unwrap(name, words[1:])
            marked = marked or wiped
        else:
            break
    carry = [Cmd("", [], local, clause.writes, clause.reads, clause.doc)] if clause.writes or clause.reads else []
    if not words:
        return carry, local
    if marked:
        local = {**local, WIPED: "1"}
    script = _inner(name, words[1:])
    if script is not None and depth < _DEPTH:
        found, after = _parse(script, local, ps=ps or name in _PS_SHELLS, depth=depth + 1)
        return found + carry, (after if name == "eval" else env)  # eval runs in this shell: its exports stay
    return [Cmd(name, words[1:], local, clause.writes, clause.reads, clause.doc)], env


def _parse(text: str, env: dict[str, str], *, ps: bool, depth: int) -> tuple[list[Cmd], dict[str, str]]:
    """A script's commands, each after those its substitutions run; ones that change directory go last, to move none."""
    out, later = [], []
    for clause in _Scan(text).run() or _crude(text):
        for script in clause.subs:
            if depth < _DEPTH:
                ran = _parse(script, env, ps=ps, depth=depth + 1)[0]
            else:
                ran = [cmd for part in _crude(script) for cmd in _resolve(part, env, ps=ps, depth=depth)[0]]
            (later if any(cmd.name in _MOVES for cmd in ran) else out).extend(ran)
        cmds, env = _resolve(clause, env, ps=ps, depth=depth)
        out += cmds
    return out + later, env


def is_powershell(raw: str) -> bool:
    """CHOCK_TOOL says which shell ran the command when the engine sets it; otherwise read the text."""
    tool = os.environ.get("CHOCK_TOOL", "").lower()
    return tool in ("powershell", "pwsh") or (tool != "bash" and bool(_POWERSHELL.search(raw)))


def commands(raw: str) -> list[Cmd]:
    """Every simple command in a command line, unwrapped from bash -c, sudo, env, xargs, subshells and cd chains."""
    ps = is_powershell(raw)
    texts = [reduce(lambda text, pair: text.replace(*pair), _PS_TEXT, raw)] if ps else [raw, _WINPATH.sub("/", raw)]
    return [cmd for text in dict.fromkeys(texts) for cmd in _parse(text, {}, ps=ps, depth=0)[0]]
