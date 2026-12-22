"""The plain loader forms: a package or module run from the network unpinned, a pipe into a shell through a
helper, Windows download tools; and the one-liners that only print or read, which are ordinary commands.

Every test reads the command text once per part, so the time grows with its length.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable, Iterator

_CONTINUATION = re.compile(r"[\\`]\r?\n")
#: Stages that pass a pipe's text on: dropped, so `fetch | tee x | env -i sh` reads as `fetch | sh`.
_FILTER = re.compile(r"\|\s*(?:tee|sed|awk|grep|tr|head|tail|cut|cat)\b[^|;&\n]*(?=\|)")
_WRAPPER = re.compile(
    r"(\|\s*)(?:(?:xargs|env|command|nohup|sudo|exec|stdbuf|timeout|nice|setsid)"
    r"(?:\s+(?:-\S+|[A-Za-z_]\w*=\S*|\{\}|\d+[smhd]?))*\s+)+"
)


def unwrapped(command: str) -> str:
    """The command with line continuations joined and pipe helpers removed."""
    return _WRAPPER.sub(r"\1", _FILTER.sub("", _CONTINUATION.sub(" ", command)))


_SPLIT = re.compile(r"\n|;|&&|\|\||\||\$\(|`|\(|\)|(?<![<>])&(?!>)")
_LEAD = re.compile(
    r"^\s*(?:(?:sudo|nohup|exec|env|call|command|nice|setsid|time|timeout|then|do)(?:\s+(?:-\S+|\d+[smhd]?))*\s+"
    r"|[A-Za-z_]\w*=\S*\s+)*"
)
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})


def _name(word: str) -> str:
    return re.split(r"[/\\]", word)[-1].lower().removesuffix(".cmd").removesuffix(".exe")


@functools.lru_cache(maxsize=1024)  # a long command repeats the same parts
def _words(raw: str) -> tuple[str, ...]:
    words = _LEAD.sub("", raw.replace('"', " ").replace("'", " ").lstrip()).split()
    if len(words) > 1 and _name(words[0]) in _SHELLS and re.fullmatch(r"-[a-z]*c", words[1]):
        words = _LEAD.sub("", " ".join(words[2:])).split()
    return (_name(words[0]), *words[1:]) if words else ()


def _parts(command: str) -> Iterator[list[str]]:
    for raw in _SPLIT.split(command):
        words = _words(raw)
        if words:
            yield list(words)


_REMOTE = re.compile(r"(?i)^(?:https?://|git\+|git://|git@|github:|gitlab:|bitbucket:)")
_VALUED = frozenset({"--python", "--with", "--index-url", "-i"})
#: Commands whose package has another name, as `npx tsc` runs `typescript`.
_BIN_OF = {"tsc": "typescript", "ng": "@angular/cli", "jest": "jest", "nest": "@nestjs/cli"}
#: The packages the repository itself declares, and the commands they ship; set for each write.
_declared: set[str] = set()


def declare(names: Iterable[str]) -> None:
    _declared.clear()
    _declared.update(names)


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


def _unpinned(spec: str, *, local: bool = False) -> bool:
    """Whether a spec can resolve to code nobody reviewed: remote, a floating tag, or no exact version.
    With `local`, the runner uses an installed copy first, so a package the repository declares passes."""
    if not spec or spec.startswith((".", "/", "~", "$")):
        return False
    if _REMOTE.match(spec) or re.search(r"(?<=.)@[A-Za-z]", spec):
        return True
    if re.fullmatch(r"[\w.-]+/[\w.-]+(?:#\S*)?", spec) and not spec.startswith("@"):
        return True  # npm's `user/repo` shorthand
    if re.search(r"(?:(?<=.)@v?\d|==\d)", spec):
        return False
    return not (local and (spec in _declared or _BIN_OF.get(spec) in _declared))


def _node_runner(words: list[str]) -> bool | None:
    """The verdict on an npm-family runner; None when the words are not one."""
    name, args = words[0], words[1:]
    local = name in ("npx", "bunx") or (name, args[:1]) in (("bun", ["x"]), ("npm", ["exec"]))
    if name in ("bun", "npm") and local:
        args = args[1:]
    fetched = (name, args[:1]) in (("pnpm", ["dlx"]), ("yarn", ["dlx"]))
    if fetched:
        return _unpinned(_target(args[1:], ("-p", "--package")))
    if not local:
        return None
    offline = {"--no-install", "--no", "--offline"} & set(args)
    return not offline and _unpinned(_target([a for a in args if a != "--"], ("-p", "--package")), local=True)


def _runs_unpinned(words: list[str]) -> bool:
    name, args = words[0], words[1:]
    node = _node_runner(words)
    if node is not None:
        return node
    if name == "uvx" or (name == "uv" and args[:2] == ["tool", "run"]):
        return _unpinned(_target(args if name == "uvx" else args[2:], ("--from",)))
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
    r"(?is)^\s*(?:python[0-9.]*|node|deno|bun)(?:\.exe)?\s+(-[A-Za-z]{0,3}c|-e|-p|--eval|--print)\s+"
    r"(\"(?:.*)\"|'(?:.*)'|process\.versions?)\s*$"
)
_IMPORTS = re.compile(r"^\s*import\s+(?:json|sys)(?:\s*,\s*(?:json|sys))*\s*;")
_STDIN = re.compile(r"json\.loads?\(\s*sys\.stdin(?:\.read\(\))?\s*\)|sys\.stdin(?:\.read\(\))?")
#: Anything that could make a printing line do more than print.
_MORE = re.compile(
    r"(?i)\b(?:eval|exec\w*|spawn\w*|import|fetch|open|system|popen|atob|getattr|globals|compile|child_process|fs|net"
    r"|https?|url\w*|socket|process|function|constructor)\b|__|\\x|\$\(|`"
)
#: Print calls and nothing else; a space or `;` can be read only one way, so the time stays linear.
_PRINTS = re.compile(r"\s*(?:(?:print|console\.log)\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)(?:\s*;)?\s*)+")
_LOCAL_REQUIRE = re.compile(r"require\(\s*['\"]\.{1,2}/[\w./-]+\.json['\"]\s*\)")


def only_prints(command: str) -> bool:
    """A lone `-c`/`-e` of print calls, or `-p` of an expression, with nothing that loads, runs or sends;
    reading JSON from standard input and `process.version` count as data."""
    found = _ONE_LINER.match(command)
    if not found:
        return False
    flag, code = found.group(1), found.group(2)
    if code.startswith("process."):
        return True
    code = _STDIN.sub("data", _IMPORTS.sub("", code[1:-1]))
    code = _LOCAL_REQUIRE.sub("data", code)
    if _MORE.search(code) or "require" in code:
        return False
    return flag in ("-p", "--print") or bool(_PRINTS.fullmatch(code))


_JSON_TOOL = re.compile(r"\|\s*python[0-9.]*\s+-m\s+json\.tool\b[^|;&\n]*")
_PIPED_CODE = re.compile(r"\|\s*((?:python[0-9.]*|node)\s+-[ce]\s+(?:\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*'))")


def reads_removed(command: str) -> str:
    """The command with pipe stages that only read their input as data taken for `cat`."""
    command = _JSON_TOOL.sub("| cat", command)
    return _PIPED_CODE.sub(lambda m: "| cat" if only_prints(m.group(1)) else m.group(0), command)
