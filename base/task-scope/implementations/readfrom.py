"""The folders a command line's relative paths are read from (stdlib only).

The shell is not followed. A line that names no way to change folder is read from the folder it starts in; a line that
does is read from every folder it could mean, so a path must be in scope from each of them.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

LIMIT = 16  # folders one line may name
MOVERS = r"(?:cd|chdir|pushd|popd|set-location|sl|push-location|pop-location)"
SHELLS = r"(?:(?:ba|z|da|k|a|mk)?sh|fish|pwsh|powershell|cmd|python[\d.]*|perl|ruby|node)"
# A word that may change folder, in any letter case; a shell or interpreter counts when it is handed a script.
BY_NAME = re.compile(
    rf"(?<![\w.-])(?:{MOVERS}|eval|source)(?![\w.-])"
    rf"|(?<![\w.-]){SHELLS}(?:\.exe)?(?![\w-])[^;&|\n]*?(?:\s[-/][a-z]*[cekp]|<<)"
    r"|(?:\A|[;&|\n({])\s*\.\s",
    re.IGNORECASE,
)
BY_OPTION = re.compile(r"(?<!\S)(?:-[A-Za-z]*C|--chdir|--directory)")  # `-C` is not the `-c` of a shell
NAMED = re.compile(
    rf"(?:(?i:(?<![\w.-]){MOVERS}(?![\w.-]))(?:[ \t]+(?:-[A-Za-z@]+|--)(?=[ \t]))*[ \t]+"
    r"|(?<!\S)-[A-Za-z]*C[ \t]*|--(?:chdir|directory)(?:=|[ \t]+))([^\s;&|()<>]+)"
)
QUOTING = re.compile(r"""\\\n|[\\'"`^]""")  # dropped before matching: `c\d`, `'c'd` are `cd` to the shell
UNNAMED = re.compile(r"[$`*?\[{]|^~[^/]|^[-+]\d*$")  # a folder only the shell can name
# The one everyday form read from one folder alone: `cd <folder> && ...`.
LEADING = re.compile(r"""\A[ \t]*cd[ \t]+('[^'$`*?]*'|"[^"$`*?\\]*"|[^\s;&|<>()'"$`*?\\{\[-][^\s;&|<>()'"$`*?\\{\[]*)[ \t]*&&""")
QUOTED = re.compile(r"""'[^']*'|"(?:[^"\\]|\\.)*\"""")
BACKGROUND = re.compile(r"(?<![&<>|])&(?![&>])")


class TooManyError(Exception):
    """The line names more folders than the guard reads."""


def may_move(text: str) -> bool:
    bare = QUOTING.sub("", text)
    return bool(BY_NAME.search(bare) or BY_OPTION.search(bare))


def real(folder: str, word: str) -> str:
    return Path(os.path.realpath(os.path.join(folder, os.path.expanduser(word)))).as_posix()


def only_folder(raw: str, start: str) -> str | None:
    """Where the line runs when it is `cd <existing folder> && ...` and nothing after can move or background it."""
    found = LEADING.match(raw)
    if not found:
        return None
    word, rest = found.group(1).strip("'\""), raw[found.end() :]
    if (word.startswith("~") and word[1:2] not in ("", "/")) or may_move(rest):
        return None
    if BACKGROUND.search(QUOTED.sub("", rest)):  # `cd x && a & b` runs b where the line started
        return None
    there = real(start, word)
    return there if os.path.isdir(there) else None


def folders(raw: str, root: str, start: str) -> list[str]:
    """Every folder a relative path of this line must be in scope from."""
    if (there := only_folder(raw, start)) is not None:
        return [there]
    if not may_move(raw):
        return [start]
    words = dict.fromkeys(w for w in NAMED.findall(QUOTING.sub("", raw)) if not UNNAMED.search(w))
    if len(words) > LIMIT:
        raise TooManyError
    named = [real(base, word) for word in words for base in (root, start)]
    return list(dict.fromkeys([Path(os.path.realpath(root)).as_posix(), start, *named]))
