"""What makes a command or a script a loader: fetching and running, encoded or inline code. Bounded reading."""

from __future__ import annotations

import functools
import itertools
import re

from devenv.download import saved_then_run
from devenv.loaders import fetches_and_runs, only_prints, reads_removed, unwrapped

#: No pattern reads a line past this, or a text past this; such input is asked about instead.
LINE_MAX, FILE_MAX = 4000, 1_000_000
TOO_LONG = "is too long to be read, so a person looks"


def too_long(text: str) -> bool:
    return len(text) > FILE_MAX or any(len(line) > LINE_MAX for line in text.split("\n"))


def readable(text: str) -> str:
    """The text with each over-long line emptied, so line numbers stand."""
    return "\n".join("" if len(line) > LINE_MAX else line for line in text.split("\n"))


_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|aria2c|fetch|lwp-download|lynx|httpie|xh)"
_INTERP = (
    r"(?:(?:ba|z|da|k|fi|c|tc|a)?sh|python[0-9.]*|node|deno|bun|perl|ruby|php|pwsh|powershell|iex|invoke-expression"
    r"|source|\$SHELL|\$\{SHELL\}|\.)"
)
#: Every run of blanks or of a path is bounded, so no input makes a pattern try it again from each place.
_PIPE_TO_INTERP = re.compile(
    rf"(?i)\b{_FETCH}\b[^|\n]{{0,1000}}\|\s{{0,100}}(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:[^\s=]+=\S*\s+)*)?"
    rf"(?:\S{{0,200}}[/\\])?{_INTERP}(?![\w.-])"
)
_SUBST_FETCH = re.compile(rf"(?i)(?:\$\(|`|<\(|\()\s{{0,100}}(?:[^\s(`]{{0,200}}[/\\])?{_FETCH}\b")
_EVAL_FETCH = re.compile(rf"(?i)\b(?:eval|iex|invoke-expression)\b[^\n]{{0,1000}}?\b{_FETCH}\b")
#: Encoded payloads. A long run counts only padded: a path is letters, digits and `/` too. `base64 -d` of a
#: file that is piped nowhere only reads it.
_ENCODED = re.compile(
    r"(?i)(?:\b(?:pwsh|powershell)(?:\.exe)?\b[^\n]{0,1000}?\s[-/]e(?:c|n[a-z]{0,12})?\s+[A-Za-z0-9+/=]{12,}"
    r"|\bbase64\s+(?:-d|--decode|-D)\b(?![ \t]+[\w.~/][\w.~/-]*[ \t]*(?:$|\n|&&|;|>))"
    r"|\bfrombase64string\b|\bcertutil\b[^\n]{0,1000}?-decode"
    r"|(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={1,2})"
)
_INLINE = re.compile(
    r"(?i)\b(?:(?:node|deno|bun)\s+(?:-e|--eval|-p|--print)|python[0-9.]*\s+(?:-[A-Za-z]{1,8}\s+)*-[A-Za-z]{0,3}c|(?:perl|ruby)\s+-e)\b"
)
#: What makes an inline program one that blocks: it reaches the network, decodes, or runs something else.
_ACTS = re.compile(
    r"(?i)\b(?:urllib\w*|requests|httpx|aiohttp|socket|https?|ftplib|smtplib|fetch|net|dns|base64|b(?:16|32|64|85)decode"
    r"|a85decode|zlib|gzip|bz2|lzma|marshal|pickle|codecs|unhexlify|fromhex|atob|fromcharcode|chr|exec\w*|eval"
    r"|compile|subprocess|popen\w*|spawn\w*|pty|child_process|__import__|importlib|runpy|getattr|globals"
    r"|__builtins__)\b|(?-i:Function|Buffer\.from)\s*\(|os\.system|(?<![\w.])system\b|\$\(|\\x[0-9a-f]{2}"
)
#: In Perl and Ruby a backtick or `%x` starts another program: looked for once, after the first such program.
_PERL_RUBY = re.compile(r"(?i)\b(?:perl|ruby)\s+-e\b")
_BACKTICK = re.compile(r"(?i)`|%x")
INLINE = "runs an inline program"
_PHP = re.compile(r"(?i)\bphp\s+-r\b")
_NETWORK = re.compile(
    rf"(?i)\b(?:{_FETCH}|nc|ncat|netcat|socat|telnet|scp|sftp|ftp|tftp|rsync|ssh)\b|\b(?:https?|ftp)://|/dev/tcp/"
)


def network(command: str) -> bool:
    return bool(_NETWORK.search(command))


def risky(command: str, *, packages: bool = True) -> str | None:
    """Why a command fetches and runs, or runs an encoded or inline payload; None when it does neither.

    `packages` counts an unpinned or remote package run (`npx x`), which is not judged in a git hook or a
    script, where running a project's own tools that way is the norm."""
    if too_long(command):
        return TOO_LONG
    plain = reads_removed(unwrapped(command))
    piped = _PIPE_TO_INTERP.search(plain) or _SUBST_FETCH.search(plain) or _EVAL_FETCH.search(plain)
    php = _PHP.search(plain) and (network(plain) or "file_get_contents" in plain)
    if piped or php or saved_then_run(plain) or fetches_and_runs(plain, packages=packages):
        return "fetches and runs code"
    inline = _INLINE.search(plain)
    if inline and only_prints(command):
        inline = None
    shells = _PERL_RUBY.search(plain) if inline else None
    acts = inline and (_ACTS.search(plain, inline.end()) or (shells and _BACKTICK.search(plain, shells.end())))
    if acts or _ENCODED.search(plain):
        return "runs an encoded or inline program"
    return INLINE if inline else None


def inline_only(command: str) -> bool:
    """A program given on the command line that neither reaches the network nor carries anything encoded."""
    found = _INLINE.search(command)
    rest = _INLINE.sub("", command)
    return bool(found) and not (network(command) or _ENCODED.search(rest) or fetches_and_runs(unwrapped(command)))


#: A script line runs a loader only when what it runs is a downloader or a runner; a line that quotes one in a
#: message or a pattern (a guard script does) is not one.
_STARTS = re.compile(
    r"(?i)^\s*(?:(?:then|do|else|sudo|nohup|exec|time|env|call)\s+|[({!]\s*|[A-Za-z_]\w*=\S*\s+)*"
    r"(?:curl|wget|iwr|irm|invoke-\w+|start-\w+|eval|iex|bash|sh|zsh|source|\.|powershell|pwsh|certutil|bitsadmin|mshta"
    r"|python[0-9.]*|node|chmod|\(new-object|new-object|\$\w+\.download\w+)(?![\w-])"
)
#: A one-line `if ...;` before the command it guards, taken off once so no part of the pattern above repeats it.
_IF = re.compile(r"(?i)^\s*if\s[^;]*;")
#: Python and JavaScript: a call that fetches, and one that runs text.
_CODE_FETCH = re.compile(r"(?:urlopen|requests\.get|httpx\.get|\bfetch|https?\.get|axios(?:\.get)?)\s*\(")
_CODE_RUN = re.compile(r"(?<![\w.])(?:exec|eval|Function)\s*\(|\.then\(\s*eval\b|os\.system\s*\(")
_CODE_SHELL = re.compile(r"(?:os\.system|execSync|(?<![\w.])exec|check_output|check_call)\s*\(\s*[\"'`]([^\n]{0,1000})")


def _commands(line: str) -> list[str]:
    """A line cut at `;`, `&&` and `||` outside quotes."""
    if ";" not in line and "&&" not in line and "||" not in line:
        return [line]
    parts, start, quote, index = [], 0, "", 0
    while index < len(line):
        char = line[index]
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == ";" or line[index : index + 2] in ("&&", "||"):
            parts.append(line[start:index])
            start = index + (1 if char == ";" else 2)
            index = start - 1
        index += 1
    return [*parts, line[start:]]


@functools.lru_cache(maxsize=64)  # one script named by many hooks is read once
def loader_text(text: str) -> bool:
    """Whether a script, shell, Python or JavaScript, downloads and runs something."""
    if len(text) > FILE_MAX:
        return False
    lines = [line for line in readable(text).split("\n") if not line.lstrip().startswith(("#", "//"))]
    code = [line for line, _ in itertools.groupby(lines)]  # a line repeated in a row says nothing new
    shell = [
        part
        for line in unwrapped("\n".join(code)).split("\n")
        for part in _commands(_IF.sub("", line))
        if _STARTS.match(part)
    ]
    whole = [line for line in unwrapped("\n".join(code)).split("\n") if _STARTS.match(_IF.sub("", line))]
    if saved_then_run("\n".join(shell)) or any(
        risky(line, packages=False) == "fetches and runs code" for line in [*whole, *shell]
    ):
        return True
    if any(_CODE_FETCH.search(line) for line in code) and any(_CODE_RUN.search(line) for line in code):
        return True
    piped = (found.group(1) for line in code for found in _CODE_SHELL.finditer(line))
    return any(risky(inner, packages=False) == "fetches and runs code" for inner in piped)


#: A command is shown to the person in full up to this, then as its head and tail, so a long harmless
#: prefix cannot hide the end.
_SHOWN_HEAD, _SHOWN_TAIL = 250, 200


def shown(command: str) -> str:
    """The command for a message: one line, control characters escaped."""
    if len(command) <= _SHOWN_HEAD + _SHOWN_TAIL:
        return f"`{_escaped(command)}`"
    cut = len(command) - _SHOWN_HEAD - _SHOWN_TAIL  # only what is shown is escaped, however long the command
    head, tail = _escaped(command[:_SHOWN_HEAD]), _escaped(command[-_SHOWN_TAIL:])
    return f"`{head[:_SHOWN_HEAD]}` ...{cut} characters... `{tail[-_SHOWN_TAIL:]}`"


def _escaped(text: str) -> str:
    return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in text)
