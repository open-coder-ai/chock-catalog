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
from pathbudget import late
from pathfeed import fed_command, shown
from pathfile import REPORTS, Extract, committed, contents, patch_names, patched, unpacks
from pathmatch import DYNAMIC, values
from pathwriters import _NO_FILTER, _filter, output

PIPES = ("|", "|&")
_PRODUCE_PATCH = frozenset(("diff", "show", "format-patch", "stash"))
_PRINTERS = frozenset(("echo", "printf"))
_TAR_VALUED = "fCTXbIgKNLVF"  # short tar letters that take a value
# long options whose value may be the next word, and where it goes (`-`: read past); `--transform` stays a member, as it renames
_TAR_LONG = {
    "--file": "f",
    "--directory": "C",
    "--exclude": "exclude",
    "--strip-components": "strip",
    **dict.fromkeys(("--files-from", "--exclude-from", "--owner", "--group", "--mode", "--mtime", "--format"), "-"),
}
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
    """`… | xargs CMD`, `xargs -a FILE CMD` and `parallel CMD ::: NAMES`: CMD judged once with each protected name."""
    found = fed_command(clause.words)
    if found is None or (found.inner == ["rmdir"] and before and all(_only_empty(w, cmd) for cmd in before)):
        return False  # `rmdir` removes an empty folder alone, and `find -empty` lists no other
    inner, mark, sources, names = found[:4]
    for source in sources:
        names = [*names, *(word for text in contents(w, source, {}) for word in text.split())]
    if not inner:  # `parallel ::: 'rm x'`: each name is a command line
        return any(w.sub(name) for name in names)
    names = [n for n in names if not late() and w.reaches(n, {}, parents=True)]
    w.budget -= 100 * len(before)  # reading an earlier stage costs too
    if w.budget < 0:
        return True
    names += [n for cmd in before for n in _printed(w, cmd)]
    names += [word for text in _here(w, clause.reads) for word in text.split()]
    names = [n for n in dict.fromkeys(names) if "\0" not in n]
    length, marks = len(shlex.join(inner)), sum(a.count(mark) for a in inner) if mark else 1
    w.budget -= sum(length + marks * len(n) for n in names)
    if w.budget < 0:
        return True  # too much to read in time: refused, since a client may let a slow hook's command through
    return any(w.sub(found.line(n)) for n in names)


def _patch_fed(w: Any, cmd: Cmd, *, mail: bool) -> bool:
    """Whether an earlier stage hands `git apply` (or `git am`: `mail`) a patch that may change a protected path."""
    if cmd.name == "cat" and patched(w, values(cmd.args), cmd.env):
        return True
    if cmd.name == "git":
        sub, _, rest = git_parts(cmd.args)
        if mail:
            return sub == "format-patch" and committed(w, rest)
        if sub in _PRODUCE_PATCH:
            paths = _pathspec(w, rest, cmd.env)
            return not paths or any(w.reaches(p, cmd.env, parents=True, whole=True) for p in paths)
    return any(w.reaches(t, cmd.env, parents=True) for t in _printed(w, cmd))


def _applies(w: Any, cmd: Cmd, before: list[Cmd]) -> bool:
    """`git apply`, `git am` or `patch` of a patch the line shows, in a here-document or through a pipe."""
    sub, _, rest = git_parts(cmd.args) if cmd.name == "git" else ("apply", [], cmd.args)
    if sub not in ("apply", "am") or (REPORTS & set(rest) and "--apply" not in rest) or "--dry-run" in rest:
        return False
    named = [p for text in _here(w, cmd.reads) for p in patch_names(text)]
    mail = sub == "am"
    return any(w.reaches(p, cmd.env, parents=True) for p in named) or any(_patch_fed(w, c, mail=mail) for c in before)


def _bundle(letters: str, *, old: bool, got: dict[str, list[str]]) -> list[str]:
    """A cluster of `tar` letters: a fused value goes into `got`; the letters whose values follow as words are returned."""
    pending = []
    for k, char in enumerate(letters):
        if char not in _TAR_VALUED:
            continue
        if not old and letters[k + 1 :]:
            got.setdefault(char, []).append(letters[k + 1 :])
            break
        pending.append(char)  # the old bundle: values follow in order
        if not old:
            break
    return pending


def _tar(args: list[str]) -> Extract | None:
    """What `tar -x` writes; None when it does not extract."""
    if not (flags_of(args) & {"-x", "--extract", "--get"} or re.match(r"[A-Za-z]*x", args[0] if args else "")):
        return None
    got: dict[str, list[str]] = {}
    members, pending = [], []
    for at, arg in enumerate(args):
        if pending:
            got.setdefault(pending.pop(0), []).append(arg)
        elif arg.startswith("--"):
            name, equals, value = arg.partition("=")
            if letter := _TAR_LONG.get(name):
                if equals:
                    got.setdefault(letter, []).append(value)
                else:
                    pending.append(letter)
        elif arg.startswith("-") or at == 0:
            pending = _bundle(arg.lstrip("-"), old=not arg.startswith("-"), got=got)
        else:
            members.append(arg)
    strip = [int(v) for v in got.get("strip", []) if v.isdigit()]
    return Extract(got.get("C", ["."])[-1], members, got.get("f", []), got.get("exclude", []), (strip or [0])[-1])


def _unzip(args: list[str]) -> Extract | None:
    """What `unzip` writes; None when it only lists or prints."""
    dest, operands, excluded, skip, leaving = ".", [], [], "", False
    for arg in args:
        if skip:
            dest, skip = (arg if skip == "d" else dest), ""
        elif arg == "-x":
            leaving = True  # what follows is left out, up to the next option
        elif arg.startswith("-") and len(arg) > 1:
            leaving = False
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
            (excluded if leaving else operands).append(arg)
    return Extract(dest, operands[1:], operands[:1], excluded, zipped=True)


def _outside(w: Any, dest: str, env: dict[str, str]) -> bool:
    """Whether an extraction lands in a folder that neither is in the repository nor holds it."""
    return w.outside(dest, env) and not w.reaches(dest, env, parents=True, whole=True)


def archive(w: Any, name: str, args: list[str], env: dict[str, str]) -> bool:
    """`tar -x` and `unzip` into a protected folder, or of a member that names a protected path."""
    if output(w, name, args, env):  # `-C DIR`, `-d DIR`
        return True
    found = _unzip(args) if name == "unzip" else _tar(args)
    if found is None:
        return False
    dest, members = found.dest, found.members
    if _outside(w, dest, env):
        return False
    if w.reaches(dest, env, parents=dest != ".") or any(
        w.reaches(posixpath.join(dest, m), env, parents=True) for m in members
    ):
        return True
    old = args[0] if args and name != "unzip" and not args[0].startswith("-") else ""
    if (name != "unzip" and flags_of(args) & {"-O", "--to-stdout"}) or "O" in old:
        return False  # the members are printed, not written
    return unpacks(w, found._replace(archives=[*found.archives, *w.reads]), env)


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
        if cmd.name in ("git", "patch") and _applies(w, cmd, before):
            return True
        found = _tar(cmd.args) if cmd.name in ("tar", "bsdtar") else None
        if (
            found
            and not _outside(w, found.dest, cmd.env)
            and any(w.reaches(t, c.env, parents=True) for c in before for t in _printed(w, c))
        ):
            return True
    return False
