"""Whether a Python script fed on standard input or given by `-c` provably writes no file: a small read-only subset, read with `ast` (stdlib only)."""

from __future__ import annotations

import ast
import re

from pathproof import parsed

# `python3 -I -`: only flags that change no file and run no other code; `-` (or nothing) reads the script from stdin.
_FLAGS = re.compile(r"-[IEsSBuqOP]+")
# -I is required: it ignores PYTHON* variables and user site-packages and keeps the working directory off sys.path.
_ISOLATED = re.compile(r"-[EsSBuqOP]*I[EsSBuqOP]*")
_CODE = re.compile(r"-([IEsSBuqOP]*)c")  # `-c`, `-Ic`: the letters before c are flags too
_EXPANDS = re.compile(r"[$`]")  # a `-c` word the shell may expand: the code Python gets is not the text shown


def _isolated(flags: list[str]) -> bool:
    """Whether the flags are all `-IEsSBuqOP...`, with -I among them."""
    return all(_FLAGS.fullmatch(a) for a in flags) and any(_ISOLATED.fullmatch(a) for a in flags)


def _python(name: str) -> bool:
    return name.rsplit("/", 1)[-1].startswith("python")


def read_only(name: str, args: list[str], scripts: list[str]) -> bool:
    """Whether `python [flags] [-]` fed these scripts on stdin can open files only for reading and use nothing unlisted.

    The subset: builtins without exec, eval, getattr and the like; no name or attribute starting with `_`; `open` only
    called, in a read mode; the imports, module names and attributes pathproof.py lists; and here always -I (pathread.py needs
    none). Anything else is not read-only.
    """
    if not scripts or not _python(name):
        return False
    return _isolated(args[:-1] if args[-1:] == ["-"] else args) and _subset(scripts)


def _subset(scripts: list[str]) -> bool:
    """Whether every script parses and stays inside the read-only subset (pathproof.py)."""
    return all(parsed(s) is not None for s in scripts)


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
