"""Database and stack wipes run by a framework's own tool, also through its runner (shared byte for byte)."""

import re
from collections.abc import Callable

from chock_shellparse import Cmd, flags_of, positionals

Hit = tuple[str, str] | None
_DIRECT = frozenset(("npx", "pnpx", "bunx", "sail", "php"))  # the next word that is not a flag is the program
_VERBED = frozenset(("pnpm", "yarn", "bun", "poetry", "uv", "pipenv", "pdm", "bundle"))
_VERBS = frozenset(("exec", "dlx", "run", "x"))
_VALUES = frozenset(("-p", "--package", "-d", "--schema", "-c", "--config", "-n", "--name", "-x", "--app", "--env"))
_PYTHON = re.compile(r"python[\d.]*|py")
#: Each tool's own variable and test value; a stack or a hosted database has none.
_TEST_ENV = {
    "rails": ("RAILS_ENV", "test"),
    "rake": ("RAILS_ENV", "test"),
    "artisan": ("APP_ENV", "testing"),
    "prisma": ("NODE_ENV", "test"),
}


def _base(word: str) -> str:
    """The program a word names: its last path segment, without an npm `@version`."""
    return word.replace("\\", "/").rsplit("/", 1)[-1].split("@")[0].lower()


def _program(args: list[str]) -> tuple[str, list[str]]:
    skip = False
    for at, arg in enumerate(args):
        if skip:
            skip = False
        elif arg.startswith("-") and arg != "-m":
            skip = arg in _VALUES
        elif arg != "-m":
            return _base(arg), args[at + 1 :]
    return "", []


def unwrapped(name: str, args: list[str]) -> tuple[str, list[str]]:
    """`npx prisma`, `bundle exec rails`, `php artisan`, `python -m alembic`: the program behind the runners."""
    while name in _DIRECT or name in _VERBED or _PYTHON.fullmatch(name):
        verbed = name in _VERBED
        name, args = _program(args)
        if verbed and name in _VERBS:
            name, args = _program(args)
    return name, args


def _prisma(words: list[str], args: list[str]) -> bool:
    return words[:2] == ["migrate", "reset"] or (words[:2] == ["db", "push"] and "--force-reset" in args)


_WIPES: dict[str, Callable[[list[str], list[str]], bool]] = {
    "prisma": _prisma,
    "artisan": lambda words, _args: words[:1] in (["migrate:fresh"], ["db:wipe"]),
    "rails": lambda words, _args: any(w.startswith("db:drop") for w in words),
    "rake": lambda words, _args: any(w.startswith("db:drop") for w in words),
    "manage.py": lambda words, _args: words[:1] == ["flush"],
    "django-admin": lambda words, _args: words[:1] == ["flush"],
    "alembic": lambda words, _args: "downgrade" in words and "base" in words,
    "cdk": lambda words, _args: words[:1] == ["destroy"],
    "wrangler": lambda words, _args: words[:2] == ["d1", "delete"],
}


def _test_database(cmd: Cmd, name: str) -> bool:
    """The command names the test database, and gives its variable (or artisan's --env) no other value."""
    if name not in _TEST_ENV:
        return False
    key, test = _TEST_ENV[name]
    keys = (key, "--env") if name == "artisan" else (key,)
    values = [cmd.env[key]] if key in cmd.env else []
    for arg, after in zip(cmd.args, [*cmd.args[1:], ""], strict=True):
        flag, equals, value = arg.partition("=")
        if flag in keys:
            values.append(value if equals else after)
    return set(values) == {test}


def _harmless(cmd: Cmd, name: str, args: list[str]) -> bool:
    """Help, a test database named on the command itself, or alembic only printing its SQL."""
    if flags_of(args) & {"--help"} or "-h" in args or (name == "alembic" and "--sql" in args):
        return True
    return _test_database(cmd, name)


def wipes(cmd: Cmd) -> Hit:
    """A command that empties a database or tears a stack down."""
    name, args = unwrapped(cmd.name, cmd.args)
    test = _WIPES.get(name)
    if test is None or _harmless(cmd, name, args):
        return None
    words = positionals(args, _VALUES)
    return ("data-wipe", " ".join((name, *words[:2]))) if test(words, args) else None
