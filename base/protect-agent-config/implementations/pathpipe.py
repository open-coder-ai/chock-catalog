"""Names a pipe hands to `xargs`, `git apply` or `tar`, and the members an archive writes (stdlib only)."""

from __future__ import annotations

import posixpath
import re
import shlex
from fnmatch import fnmatchcase
from itertools import takewhile
from typing import Any

from chock_shellparse import flags_of, git_parts
from chock_shellparse.parse import _ASSIGN, Cmd, _base, _Clause, _inner, _Scan
from chock_shellparse.wrappers import WRAPPERS, unwrap
from pathfeed import shown
from pathmatch import DYNAMIC, values
from pathwriters import _NO_FILTER, _filter, output

PIPES = ("|", "|&")
_PATCHED = re.compile(r"^(?:\+\+\+ |--- |rename (?:to|from) |copy to |diff --git a/\S+ )(?:[ab]/)?(\S+)", re.MULTILINE)
_REPORTS = frozenset(("--check", "--stat", "--numstat", "--summary"))
_PRODUCE_PATCH = frozenset(("diff", "show", "format-patch", "stash"))
_PRINTERS = frozenset(("echo", "printf"))
_TAR_VALUED = "fCTXbIgKNLVF"  # short tar letters that take a value
_TAR_LONG = frozenset(("--file", "--directory", "--files-from", "--exclude-from", "--exclude"))
_UNZIP_LOOKS = frozenset("lvtpcZz")  # unzip letters that only list, test or print


class _Operators(_Scan):
    """The shared reader, also noting the operator that ends each clause."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.op, self.after = "", []

    def _paren(self, paren: str) -> None:
        self.op = paren
        super()._paren(paren)

    def _end(self) -> None:
        held = len(self.done)
        super()._end()
        if len(self.done) > held:
            self.after.append(self.op)
        self.op = ""


def clauses(text: str, fallback: Any) -> list[tuple[_Clause, str]]:
    """Each clause of a script with the operator after it; `fallback` splits text whose quotes do not balance."""
    scan = _Operators(text)
    found = scan.run()
    if not found:
        return [(clause, "") for clause in fallback(text)]
    return list(zip(found, scan.after, strict=True))


def _fed_command(words: list[str]) -> tuple[list[str], str] | None:
    """The command `xargs` runs and the text it replaces with a name (empty: names are appended), or None."""
    rest = list(words)
    while rest and (_ASSIGN.match(rest[0]) or (_base(rest[0]) in WRAPPERS and _base(rest[0]) != "xargs")):
        rest = rest[1:] if _ASSIGN.match(rest[0]) else unwrap(_base(rest[0]), rest[1:])[0]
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
    return inner, mark


def _pathspec(w: Any, args: list[str], env: dict[str, str]) -> list[str]:
    """The paths a git listing or diff is limited to: what follows `--`, else the operands that exist on disk."""
    if "--" in args:
        return args[args.index("--") + 1 :]
    return [a for a in args if not a.startswith("-") and w.exists(a, env)]


def _scope(w: Any, path: str, env: dict[str, str]) -> list[str]:
    """The names a listing of `path` can give that are, or hold, a protected path."""
    if DYNAMIC.search(path) and "$" not in path:  # a glob pathspec: the protected entries it matches
        return [p for p in w.under(".", env) if fnmatchcase(p, path) or fnmatchcase(posixpath.basename(p), path)]
    return [*w.under(path, env), *([path] if w.reaches(path, env, parents=True) else [])]


def _listed(w: Any, cmd: Cmd) -> list[str] | None:
    """The protected names `find`, `git ls-files` or `git diff --name-only` can print; None for any other command."""
    if cmd.name == "find":
        given = cmd.args[sum(1 for _ in takewhile(lambda a: a in ("-L", "-H", "-P"), cmd.args)) :]
        starts = list(takewhile(lambda a: not a.startswith(("-", "(", "!")), given))
        keep = _filter(given[len(starts) :])
        return [
            c for s in starts or ["."] for c in w.under(s, cmd.env) if keep(c) or (s != "." and w.reaches(s, cmd.env))
        ]
    if cmd.name != "git":
        return None
    sub, _, rest = git_parts(cmd.args)
    if sub != "ls-files" and not (sub == "diff" and "--name-only" in rest):
        return None
    paths = [a for a in rest if not a.startswith("-")] if sub == "ls-files" else _pathspec(w, rest, cmd.env)
    return [c for p in paths or ["." if sub == "ls-files" else w.root] for c in _scope(w, p, cmd.env)]


def _printed(w: Any, cmd: Cmd) -> list[str]:
    """The names one stage of a pipeline can hand on that may be protected."""
    if (found := _listed(w, cmd)) is not None:
        return found
    if cmd.name in _PRINTERS:
        return [word for text in shown(cmd, w.docs)[0] for word in re.split(r"[\s\0]+", text) if word]
    words = values(cmd.args)
    if cmd.name in ("grep", "egrep", "fgrep", "rg"):
        words = words[1:]  # the first operand is the pattern, not a file
    return [t for t in words if not DYNAMIC.search(t) and w.reaches(t, cmd.env, parents=True)]


def _only_empty(w: Any, cmd: Cmd) -> bool:
    """A `find … -empty` that names no protected path and has no `-o`, `!` or `-not` to widen it."""
    return (
        cmd.name == "find"
        and "-empty" in cmd.args
        and not _NO_FILTER & set(cmd.args)
        and not any(w.reaches(a, cmd.env) for a in values(cmd.args))
    )


def _here(w: Any, reads: list[str]) -> list[str]:
    return [w.docs[r] for r in reads if r in w.docs]


def _xargs(w: Any, clause: _Clause, before: list[Cmd]) -> bool:
    """`… | xargs CMD`: CMD judged once with each protected name the line can feed it."""
    found = _fed_command(clause.words)
    if found is None or not found[0]:
        return False
    inner, mark = found
    if inner == ["rmdir"] and before and all(_only_empty(w, cmd) for cmd in before):
        return False  # `rmdir` removes an empty folder alone, and `find -empty` lists no other
    w.budget -= 100 * len(before)  # reading an earlier stage costs too
    if w.budget < 0:
        return True
    names = [n for cmd in before for n in _printed(w, cmd)]
    names += [word for text in _here(w, clause.reads) for word in text.split()]
    names = [n for n in dict.fromkeys(names) if "\0" not in n]
    length, marks = len(shlex.join(inner)), sum(a.count(mark) for a in inner) if mark else 1
    w.budget -= sum(length + marks * len(n) for n in names)
    if w.budget < 0:
        return True  # too much to read in time: refused, since a client may let a slow hook's command through
    return any(
        w.sub(shlex.join([a.replace(mark, n) for a in inner]) if mark else shlex.join([*inner, n])) for n in names
    )


def _patch_fed(w: Any, cmd: Cmd) -> bool:
    """Whether an earlier stage hands `git apply` a patch that may change a protected path."""
    if cmd.name == "git":
        sub, _, rest = git_parts(cmd.args)
        if sub in _PRODUCE_PATCH:
            paths = _pathspec(w, rest, cmd.env)
            return not paths or any(w.reaches(p, cmd.env, parents=True, whole=True) for p in paths)
    return any(w.reaches(t, cmd.env, parents=True) for t in _printed(w, cmd))


def _applies(w: Any, cmd: Cmd, before: list[Cmd]) -> bool:
    """`git apply` of a patch the line shows, in a here-document or through a pipe."""
    sub, _, rest = git_parts(cmd.args)
    if sub != "apply" or (_REPORTS & set(rest) and "--apply" not in rest):
        return False
    named = [p for text in _here(w, cmd.reads) for p in _PATCHED.findall(text) if p != "/dev/null"]
    return any(w.reaches(p, cmd.env, parents=True) for p in named) or any(_patch_fed(w, c) for c in before)


def _bundle(letters: str, *, old: bool) -> tuple[str, list[str]]:
    """A cluster of `tar` letters: the folder fused to `C`, and the letters whose values follow as words."""
    dest, pending = "", []
    for k, char in enumerate(letters):
        if char not in _TAR_VALUED:
            continue
        if old:
            pending.append(char)  # the old bundle: values follow in order
            continue
        tail = letters[k + 1 :]
        return (tail if char == "C" else ""), ([] if tail else [char])
    return dest, pending


def _tar(args: list[str]) -> tuple[str, list[str]] | None:
    """The folder `tar -x` writes into and the members it is limited to; None when it does not extract."""
    if not (flags_of(args) & {"-x", "--extract", "--get"} or re.match(r"[A-Za-z]*x", args[0] if args else "")):
        return None
    dest, members, pending = ".", [], []
    for at, arg in enumerate(args):
        if pending:
            dest = arg if pending.pop(0) == "C" else dest
        elif arg.startswith("--"):
            name, equals, value = arg.partition("=")
            if name == "--directory" and equals:
                dest = value
            elif name in _TAR_LONG and not equals:
                pending.append("C" if name == "--directory" else "f")
        elif arg.startswith("-") or at == 0:
            fused, pending = _bundle(arg.lstrip("-"), old=not arg.startswith("-"))
            dest = fused or dest
        else:
            members.append(arg)
    return dest, members


def _unzip(args: list[str]) -> tuple[str, list[str]] | None:
    """The folder `unzip` writes into and the members it is limited to; None when it only lists or prints."""
    dest, operands, skip = ".", [], ""
    for arg in args:
        if skip:
            dest, skip = (arg if skip == "d" else dest), ""
        elif arg == "-x":
            break  # what follows is left out
        elif arg.startswith("-") and len(arg) > 1:
            letters = arg[1:].partition("d")[0].partition("P")[0]
            if _UNZIP_LOOKS & set(letters):
                return None
            rest = arg[1 + len(letters) :]
            if rest[:1] in ("d", "P"):
                if rest[1:]:
                    dest = rest[1:] if rest[0] == "d" else dest
                else:
                    skip = rest[0]
        else:
            operands.append(arg)
    return dest, operands[1:]


def _outside(w: Any, dest: str, env: dict[str, str]) -> bool:
    """Whether an extraction lands in a folder that neither is in the repository nor holds it."""
    return w.outside(dest, env) and not w.reaches(dest, env, parents=True, whole=True)


def archive(w: Any, name: str, args: list[str], env: dict[str, str]) -> bool:
    """`tar -x` and `unzip` into a protected folder, or of a member that names a protected path."""
    if output(w, name, args, env):  # `-C DIR`, `-d DIR`
        return True
    found = _tar(args) if name == "tar" else _unzip(args)
    if found is None:
        return False
    dest, members = found
    if _outside(w, dest, env):
        return False
    return w.reaches(dest, env, parents=dest != ".") or any(
        w.reaches(posixpath.join(dest, m), env, parents=True) for m in members
    )


def _script(words: list[str]) -> str:
    """The script of a `bash -c SCRIPT` clause that holds a pipe of its own, else empty."""
    rest = list(words)
    while rest and (_ASSIGN.match(rest[0]) or _base(rest[0]) in WRAPPERS):
        rest = rest[1:] if _ASSIGN.match(rest[0]) else unwrap(_base(rest[0]), rest[1:])[0]
    script = _inner(_base(rest[0]), rest[1:]) if rest else None
    return script if script and "|" in script else ""


def fed(w: Any, clause: _Clause, cmds: list[Cmd], before: list[Cmd]) -> bool:
    """Whether what the line feeds this stage of a pipeline reaches a protected path."""
    if _xargs(w, clause, before) or ((script := _script(clause.words)) and w.sub(script)):
        return True
    for cmd in cmds:
        if cmd.name == "git" and _applies(w, cmd, before):
            return True
        found = _tar(cmd.args) if cmd.name == "tar" else None
        if (
            found
            and not _outside(w, found[0], cmd.env)
            and any(w.reaches(t, c.env, parents=True) for c in before for t in _printed(w, c))
        ):
            return True
    return False
