"""Whether a Python script fed on standard input or given by `-c` provably writes no file: a small read-only subset, read with `ast` (stdlib only)."""

from __future__ import annotations

import ast
import re

from pathset import hit

# `python3 -I -`: only flags that change no file and run no other code; `-` (or nothing) reads the script from stdin.
_FLAGS = re.compile(r"-[IEsSBuqOP]+")
# -I is required: it ignores PYTHON* variables and user site-packages and keeps the working directory off sys.path.
_ISOLATED = re.compile(r"-[EsSBuqOP]*I[EsSBuqOP]*")
# What each importable module may be used for; anything else it holds is unknown, so not read-only.
_MODULES = {
    "json": frozenset(("load", "loads", "dumps", "JSONDecodeError")),
    "sys": frozenset(("argv", "stdin", "stdout", "stderr", "exit")),
    "os": frozenset(("listdir", "path", "sep")),
    "os.path": frozenset(
        (
            *("abspath", "basename", "dirname", "exists", "expanduser", "getmtime", "getsize", "isdir", "isfile"),
            *("join", "realpath", "relpath", "sep", "split", "splitext"),
        )
    ),
    "glob": frozenset(("glob", "iglob")),
    "pathlib": frozenset(("Path",)),
    "re": frozenset(
        (
            *("DOTALL", "I", "IGNORECASE", "M", "MULTILINE", "S", "escape", "findall", "finditer", "fullmatch"),
            *("match", "search", "split", "sub"),
        )
    ),
    "collections": frozenset(("Counter", "OrderedDict", "defaultdict")),
}
_STREAMS = frozenset(("sys.stdin", "sys.stdout", "sys.stderr"))
_STREAM = frozenset(("flush", "read", "readline", "readlines", "write"))
_CLASS = "pathlib.Path"  # only called, or asked for home() and cwd(): `Path.replace(a, b)` renames a file
_REFS = _STREAMS | {"os.path", "sys.argv", _CLASS}  # imported names whose use stays tracked
# Attributes allowed on a value whose type the tree does not show: reads of str, bytes, list, dict, set, Counter,
# re matches, open files and Path objects. None of these writes a file on any of them.
_METHODS = frozenset(
    (
        *("add", "append", "as_posix", "capitalize", "casefold", "center", "count", "decode", "difference", "encode"),
        *("end", "endswith", "exists", "expanduser", "extend", "find", "format", "get", "glob", "group", "groupdict"),
        *("groups", "index", "insert", "intersection", "is_dir", "is_file", "isalnum", "isalpha", "isdigit"),
        *("islower", "isspace", "isupper", "items", "iterdir", "join", "joinpath", "keys", "ljust", "lower", "lstrip"),
        *("most_common", "name", "parent", "parents", "partition", "parts", "pop", "read", "read_bytes", "read_text"),
        *("readline", "readlines", "relative_to", "removeprefix", "removesuffix", "resolve", "reverse", "rfind"),
        *("rglob", "rjust", "rpartition", "rsplit", "rstrip", "setdefault", "sort", "split", "splitlines", "st_mtime"),
        *("st_size", "start", "startswith", "stat", "stem", "strip", "suffix", "title", "union", "update", "upper"),
        *("values", "zfill"),
    )
)
_REPLACE_ARGS = 2  # str.replace(old, new); Path.replace takes one argument and renames
# A coding line makes Python read the file as other text than `ast` is given here.
_CODING = re.compile(r"\A(?:.*\n)??[ \t\f]*#.*?coding[:=]")
_BANNED = frozenset(
    (
        *("exec", "eval", "compile", "getattr", "setattr", "delattr", "globals", "locals", "vars"),
        *("breakpoint", "help", "input", "memoryview"),
    )
)
_OPEN_KEYS = frozenset(("mode", "encoding", "errors", "newline", "buffering"))
_OPEN_POSITIONAL = 2  # open(file, mode): buffering and the rest go by keyword, opener never
_READ_MODE = re.compile(r"[rbt]*")
_CODE = re.compile(r"-([IEsSBuqOP]*)c")  # `-c`, `-Ic`: the letters before c are flags too
_EXPANDS = re.compile(r"[$`]")  # a `-c` word the shell may expand: the code Python gets is not the text shown


def _isolated(flags: list[str]) -> bool:
    """Whether the flags are all `-IEsSBuqOP...`, with -I among them."""
    return all(_FLAGS.fullmatch(a) for a in flags) and any(_ISOLATED.fullmatch(a) for a in flags)


def _python(name: str) -> bool:
    return name.rsplit("/", 1)[-1].startswith("python")


def _open(call: ast.Call) -> bool:
    """`open(path)`, `open(path, 'r'|'rb'|'rt')`, with only encoding, errors, newline or buffering besides."""
    if len(call.args) > _OPEN_POSITIONAL or any(isinstance(a, ast.Starred) for a in call.args):
        return False
    if any(k.arg not in _OPEN_KEYS for k in call.keywords):  # `**kw` has arg None
        return False
    modes = [*call.args[1:2], *(k.value for k in call.keywords if k.arg == "mode")]
    return all(
        isinstance(m, ast.Constant) and isinstance(m.value, str) and _READ_MODE.fullmatch(m.value) for m in modes
    )


def _aliases(node: ast.AST) -> list[tuple[str, str]] | None:
    """Each name one import statement binds, with what it stands for; None for an import outside the lists."""
    if isinstance(node, ast.Import):
        if any(a.name not in _MODULES for a in node.names):
            return None
        firsts = [a.name if a.asname else a.name.split(".")[0] for a in node.names]
        return [(a.asname or first, first) for a, first in zip(node.names, firsts, strict=True)]
    if isinstance(node, ast.ImportFrom):
        allowed = None if node.level else _MODULES.get(node.module or "")
        if allowed is None or any(a.name not in allowed for a in node.names):
            return None
        return [(a.asname or a.name, f"{node.module}.{a.name}") for a in node.names]
    return []


def _imports(tree: ast.Module) -> tuple[dict[str, str], bool] | None:
    """The module, stream or class each imported name stands for, and whether pathlib came in.

    None for any other import, and for a name imported as two things: the tree does not show which it holds.
    """
    found: dict[str, str] = {}
    for node in ast.walk(tree):
        aliases = _aliases(node)
        if aliases is None or any(found.setdefault(name, full) != full for name, full in aliases):
            return None
    bound = {name: full for name, full in found.items() if full in _REFS or full in _MODULES}
    return bound, any(full.split(".")[0] == "pathlib" for full in found.values())


def _ref(node: ast.AST, bound: dict[str, str]) -> str | None:
    """The module, stream, class or argument list an expression is, when the tree shows it."""
    if isinstance(node, ast.Name):
        return bound.get(node.id)
    if not isinstance(node, ast.Attribute):
        return None
    base = _ref(node.value, bound)
    if base is None or node.attr not in _MODULES.get(base, ()):
        return None
    full = f"{base}.{node.attr}"
    return full if full in _REFS else None


def _names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        return [node.attr]
    return [node.arg] if isinstance(node, ast.keyword) and node.arg else []


class _Tree:
    """What one script's imports and calls say about each of its nodes."""

    def __init__(self, tree: ast.Module, found: tuple[dict[str, str], bool]) -> None:
        nodes = list(ast.walk(tree))
        bound, pathlib = found
        called = [n for n in nodes if isinstance(n, ast.Call)]
        self.bound = bound
        self.banned = _BANNED | {"type"} if pathlib else _BANNED  # `type(p).replace` is Path.replace
        self.calls = {id(n.func) for n in called}
        self.values = {id(n.value) for n in nodes if isinstance(n, ast.Attribute)}
        self.replaces = {
            id(n.func)
            for n in called
            if len(n.args) == _REPLACE_ARGS and not n.keywords and not any(isinstance(a, ast.Starred) for a in n.args)
        }

    def stays(self, node: ast.AST) -> bool:
        """Whether one node stays inside the read-only subset."""
        # class bodies and match patterns reach attributes by a name `_names` never sees
        if isinstance(node, (ast.ClassDef, ast.Match)) or any(
            n.startswith("_") or n in self.banned for n in _names(node)
        ):
            return False
        if isinstance(node, ast.Call):
            return not (isinstance(node.func, ast.Name) and node.func.id == "open") or _open(node)
        return not isinstance(node, (ast.Name, ast.Attribute)) or self.used(node)

    def used(self, node: ast.Name | ast.Attribute) -> bool:
        """Whether a name or attribute is used in a way that shows what it can do."""
        if isinstance(node, ast.Attribute) and not (isinstance(node.ctx, ast.Load) and self.attribute(node)):
            return False
        if isinstance(node, ast.Name):
            if node.id in self.bound and not isinstance(node.ctx, ast.Load):
                return False  # an imported name rebound
            if node.id == "open" and id(node) not in self.calls:
                return False  # `f = open` hides the mode a later call passes
        kind = _ref(node, self.bound)
        if kind in _MODULES:  # a module only as `module.name`: `o = os` hides what a later attribute is
            return id(node) in self.values
        return kind != _CLASS or id(node) in self.values or id(node) in self.calls

    def attribute(self, node: ast.Attribute) -> bool:
        base = _ref(node.value, self.bound)
        if base in _MODULES:
            return node.attr in _MODULES[base]
        if base in _STREAMS:
            return node.attr in _STREAM
        if base == _CLASS:
            return node.attr in ("home", "cwd")
        if node.attr == "replace":
            return id(node) in self.replaces
        return node.attr in _METHODS


def read_only(name: str, args: list[str], scripts: list[str]) -> bool:
    """Whether `python [flags] [-]` fed these scripts on stdin can open files only for reading and use nothing unlisted.

    The subset: builtins without exec, eval, getattr and the like; no name or attribute starting with `_`; `open` only
    called, in a read mode; the imports, module names and attributes listed above; and here always -I (pathread.py needs
    none). Anything else is not read-only.
    """
    if not scripts or not _python(name):
        return False
    return _isolated(args[:-1] if args[-1:] == ["-"] else args) and _subset(scripts)


def _parsed(script: str) -> ast.Module | None:
    """The tree of a script that stays inside the read-only subset, else None."""
    if _CODING.search(script):
        return None
    try:
        tree = ast.parse(script)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    found = _imports(tree)
    seen = None if found is None else _Tree(tree, found)
    return tree if seen is not None and all(seen.stays(n) for n in ast.walk(tree)) else None


def _subset(scripts: list[str]) -> bool:
    """Whether every script parses and stays inside the read-only subset."""
    return all(_parsed(s) is not None for s in scripts)


def _written_out(node: ast.AST) -> list[str]:
    """The literal strings an expression handed to print or a stream shows as they are (not those a call takes)."""
    if isinstance(node, ast.Call):
        return []
    if isinstance(node, ast.Constant):
        return [node.value] if isinstance(node.value, str) else []
    return [s for child in ast.iter_child_nodes(node) for s in _written_out(child)]


def only_reads(script: str, *, argv: bool) -> bool:
    """Whether a script provably only reads, so the line may be judged without it.

    `argv` says words follow it on the line: it must use sys.argv for them. A protected name the script prints as its
    own text is not a read, and leaves the script to be judged by what it names.
    """
    tree = _parsed(script)
    if tree is None:
        return False
    nodes = list(ast.walk(tree))
    found = _imports(tree)
    if argv and not any(_ref(n, found[0] if found else {}) == "sys.argv" for n in nodes):
        return False
    return not any(
        hit(text)
        for n in nodes
        if isinstance(n, ast.Call)
        and isinstance(n.func, (ast.Name, ast.Attribute))
        and (n.func.id if isinstance(n.func, ast.Name) else n.func.attr) in ("print", "write")
        for arg in n.args
        for text in _written_out(arg)
    )


def _opened(tree: ast.Module) -> set[str]:
    """The literal paths a read-only script passes straight to `open()`."""
    return {
        n.args[0].value
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "open"
        and n.args
        and isinstance(n.args[0], ast.Constant)
        and isinstance(n.args[0].value, str)
    }


def judged(name: str, args: list[str], scripts: list[str]) -> list[str]:
    """The script text the guard judges: a read-only script without the quoted paths it only opens to read; any other as given.

    Every other string stays: a read-only script that merely names a protected path (`print('.mcp.json')`) is judged as before.
    """
    return [_strip(s) for s in scripts] if read_only(name, args, scripts) else scripts


def _strip(script: str) -> str:
    """A read-only script without the quoted paths it only opens to read."""
    for path in _opened(ast.parse(script)):
        script = script.replace(f"'{path}'", "''").replace(f'"{path}"', '""')
    return script


def inline(name: str, args: list[str]) -> list[str] | None:
    """`python -I [flags] -c CODE`, CODE last and inside the read-only subset: the arguments with CODE judged as `judged`
    judges a script. None for any other command; CODE holding `$` or a backquote is never read-only."""
    found = _CODE.fullmatch(args[-2]) if len(args) > 1 and _python(name) else None
    if found is None or _EXPANDS.search(args[-1]):
        return None
    flags = [*args[:-2], *([f"-{found.group(1)}"] if found.group(1) else [])]
    return [*args[:-1], _strip(args[-1])] if _isolated(flags) and _subset([args[-1]]) else None


def one_liner(name: str, args: list[str]) -> list[str] | None:
    """`inline`, and `python -c CODE` without -I when CODE imports nothing (no module a file in the working directory
    could stand in for) and opens a literal path to read."""
    if (code := inline(name, args)) is not None:
        return code
    found = _CODE.fullmatch(args[-2]) if len(args) > 1 and _python(name) else None
    if found is None or _EXPANDS.search(args[-1]):
        return None
    flags = [*args[:-2], *([f"-{found.group(1)}"] if found.group(1) else [])]
    if not all(_FLAGS.fullmatch(a) for a in flags) or not _subset([args[-1]]):
        return None
    imports = any(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(ast.parse(args[-1])))
    stripped = _strip(args[-1])
    return None if imports or stripped == args[-1] else [*args[:-1], stripped]
