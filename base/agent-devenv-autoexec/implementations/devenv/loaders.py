"""The plain loader forms: a package or module run from the network unpinned, a pipe into a shell through a
helper, Windows download tools; and the one-liners that only print, which are ordinary commands.

Every test reads the command text once per part, so the time grows with its length.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

_CONTINUATION = re.compile(r"[\\`]\r?\n")
#: Stages that pass a pipe's text on: dropped, so `fetch | tee x | env -i sh` reads as `fetch | sh`.
_TEE = re.compile(r"\|\s*tee\b[^|;&\n]*(?=\|)")
_WRAPPER = re.compile(r"(\|\s*)(?:(?:xargs|env)(?:\s+(?:-\S+|[A-Za-z_]\w*=\S*|\{\}))*\s+)+")


def unwrapped(command: str) -> str:
    """The command with line continuations joined and pipe helpers removed."""
    return _WRAPPER.sub(r"\1", _TEE.sub("", _CONTINUATION.sub(" ", command)))


_SPLIT = re.compile(r"\n|;|&&|\|\||\||(?<![<>])&(?!>)")
_LEAD = re.compile(r"^\s*(?:(?:sudo|nohup|exec|env|call)\s+|[A-Za-z_]\w*=\S*\s+)*")


def _parts(command: str) -> Iterator[list[str]]:
    for raw in _SPLIT.split(command):
        words = _LEAD.sub("", raw).replace('"', "").replace("'", "").split()
        if words:
            yield [re.split(r"[/\\]", words[0])[-1].lower().removesuffix(".cmd").removesuffix(".exe"), *words[1:]]


_REMOTE = re.compile(r"(?i)^(?:https?://|git\+|git://|git@|github:|gitlab:|bitbucket:)")
_VALUED = frozenset({"--python", "--with", "--index-url", "-i"})


def _target(args: list[str], package_flags: tuple[str, ...]) -> str:
    """The package a launcher runs: the value of a package flag, else its first operand."""
    index = 0
    while index < len(args):
        word = args[index]
        flag, eq, value = word.partition("=")
        if flag in package_flags:
            return value if eq else next(iter(args[index + 1 :]), "")
        if not word.startswith("-"):
            return word
        index += 2 if word in _VALUED else 1
    return ""


def _unpinned(spec: str) -> bool:
    """Whether a package spec can resolve to code nobody reviewed: remote, or no exact version."""
    if not spec or spec.startswith((".", "/", "~", "$")):
        return False
    if _REMOTE.match(spec):
        return True
    if re.fullmatch(r"[\w.-]+/[\w.-]+(?:#\S*)?", spec) and not spec.startswith("@"):
        return True  # npm's `user/repo` shorthand
    return not re.search(r"(?:(?<=.)@v?\d|==\d)", spec)


def _runs_unpinned(words: list[str]) -> bool:
    name, args = words[0], words[1:]
    if name in ("npx", "bunx"):
        offline = {"--no-install", "--no", "--offline"} & set(args)
        return not offline and _unpinned(_target(args, ("-p", "--package")))
    if name == "uvx":
        return _unpinned(_target(args, ("--from",)))
    if name == "pipx" and args[:1] == ["run"]:
        return _unpinned(_target(args[1:], ("--spec",)))
    if name == "deno" and args[:1] == ["run"]:
        spec = _target(args[1:], ())
        return bool(_REMOTE.match(spec)) or (spec.startswith(("npm:", "jsr:")) and not re.search(r".@\d", spec))
    if name == "go" and args[:1] == ["run"]:
        spec = _target(args[1:], ())
        module = "." in spec.split("/", 1)[0] and not spec.startswith(".") and "/" in spec
        return spec.endswith("@latest") or (module and "@v" not in spec)
    return False


_PIP = re.compile(r"^(?:pip[0-9.]*|uv)$")


def _installs_remote(words: list[str]) -> bool:
    args = words[1:]
    pip = _PIP.match(words[0]) or (words[0].startswith("python") and args[:2] == ["-m", "pip"])
    return bool(pip) and "install" in args and any(_REMOTE.match(word) for word in args)


_WINDOWS = re.compile(
    r"(?i)\b(?:certutil\b[^\n]{0,500}?-urlcache\b|bitsadmin\b[^\n]{0,500}?https?://"
    r"|mshta(?:\.exe)?\s+[\"']?(?:https?:|javascript:|vbscript:))"
)
_IEX = re.compile(r"(?i)(?:\biex\b|\binvoke-expression\b)")
_DOWNLOAD_STRING = re.compile(r"(?i)\.download(?:string|data)(?:async|taskasync)?\s*\(")


def fetches_and_runs(command: str, *, packages: bool = True) -> bool:
    """With `packages`, an unpinned or remote package run counts too."""
    if _WINDOWS.search(command) or (_DOWNLOAD_STRING.search(command) and _IEX.search(command)):
        return True
    if not packages:
        return False
    installed = False
    for words in _parts(command):
        if _runs_unpinned(words) or (installed and words[0] not in ("echo", "pip", "pip3")):
            return True
        installed = installed or _installs_remote(words)
    return False


_ONE_LINER = re.compile(
    r"(?is)^\s*(?:python[0-9.]*|node|deno|bun)(?:\.exe)?\s+(-c|-e|-p|--eval|--print)\s+(?:\"(.*)\"|'(.*)')\s*$"
)
#: Anything that could make a printing line do more than print.
_MORE = re.compile(
    r"(?i)\b(?:eval|exec\w*|spawn\w*|import|fetch|open|system|popen|atob|getattr|globals|compile|child_process|fs|net"
    r"|https?|url\w*|socket|process|function|constructor)\b|__|\\x|\$\(|`"
)
_PRINTS = re.compile(r"\s*(?:(?:print|console\.log)\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*;?\s*)+")
_LOCAL_REQUIRE = re.compile(r"require\(\s*['\"]\.{1,2}/[\w./-]+\.json['\"]\s*\)")


def only_prints(command: str) -> bool:
    """A lone `-c`/`-e` of print calls, or `-p` of an expression, with nothing that loads, runs or sends."""
    found = _ONE_LINER.match(command)
    if not found:
        return False
    flag, code = found.group(1), found.group(2) if found.group(2) is not None else found.group(3)
    code = _LOCAL_REQUIRE.sub("data", code)
    if _MORE.search(code) or "require" in code:
        return False
    return flag in ("-p", "--print") or bool(_PRINTS.fullmatch(code))
