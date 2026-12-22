"""Download-then-run: a command saves a file from the network and a later part of it runs that file.

Quotes are dropped and the command is cut at its separators; each part is read once, so the time grows
with the length of the command.
"""

from __future__ import annotations

import re

_SPLIT = re.compile(r"\n|;|&&|\|\||\||(?<![<>])&(?!>)")
_WEB = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|aria2c|start-bitstransfer)"
_FETCHER = re.compile(rf"(?i)(?<![\w-]){_WEB}(?:\.exe)?(?![\w-])")
#: The flags that name the saved file, per downloader; `-so f`, `-qO f` and `--output=f` alike.
_SAVES = re.compile(
    r"(?:(?i:(?<!\S)-(?:outfile|destination))[: ]\s*|(?<!\S)-[A-Za-z]*[oO]\s*|(?<!\S)--(?:output|output-document|out)[= ]|(?<![0-9&])>>?\s*)"
    r"([^\s<>()]+)"
)
_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>()]+")
#: .NET's downloader; whatever it saves, any launcher after it runs it.
_DOTNET = re.compile(r"(?i)\.downloadfile(?:async|taskasync)?\s*\(")
_LAUNCH = re.compile(r"(?i)(?<![\w.-])(?:start-process|saps|invoke-item|ii|start)(?![\w.-])")
_RUNNER = re.compile(
    r"(?i)^(?:sudo\s+(?:-\S+\s+)*)?(?:(?:nohup|exec|call|env)\s+)*"
    r"(?:(?:\S*[/\\])?(?:(?:ba|z|da|k|fi|c|tc|a)?sh|python[0-9.]*|node|deno|bun|perl|ruby|php|pwsh|powershell|cmd|wscript|cscript|msiexec)(?:\.exe)?"
    r"|source|\.|&|start-process|saps|invoke-item|ii|start)(?:\s+(?:-\S+|/\S+(?=\s)|run))*\s+<?\s*"
)


def _name(path: str) -> str:
    return re.split(r"[/\\]", path.rstrip("/\\,"))[-1].lower()


def _saved(part: str) -> set[str]:
    """The names one downloader part may leave on disk; with no file flag, the last segment of its URL."""
    names = {_name(found) for found in _SAVES.findall(part)}
    if not names or re.search(r"(?<!\S)(?:-[A-Za-z]*O(?![A-Za-z])|--remote-name)", part) or "wget" in part.lower():
        names |= {_name(url.split("?", 1)[0]) for url in _URL.findall(part)}
    return names - {"", "-", "null", "nul", "$null"}


#: `eval "$(cat f)"` runs the text of f.
_CAT = re.compile(r"(?i)(?:^|\s)(?:eval|source|\.|iex)\s+\$?\(\s*cat\s+([^\s()]+)")


def _runs(part: str, saved: set[str]) -> bool:
    read = _CAT.search(part)
    if read and _name(read.group(1)) in saved:
        return True
    found = _RUNNER.match(part)
    if found:
        rest = part[found.end() :].split()
    else:
        rest = part.split()
        if not rest or not re.search(r"[/\\$%]", rest[0]):
            return False
    return bool(rest) and _name(rest[0]) in saved


def saved_then_run(command: str) -> bool:
    text = command.replace('"', "").replace("'", "")
    dotnet = _DOTNET.search(text)
    if dotnet and _LAUNCH.search(text, dotnet.end()):
        return True
    saved: set[str] = set()
    for raw in _SPLIT.split(text):
        part = raw.strip().lstrip("({ ").rstrip(")} ")
        if saved and _runs(part, saved):
            return True
        if _FETCHER.search(part):
            saved |= _saved(part)
    return False
