"""The folders the shell may be in as each command of a line runs: `cd`, `pushd`, `popd`, `( )` and `git -C` (stdlib only).

Where the line leaves it open whether a `cd` took effect, or where it went, the folder before still counts beside the new one.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path

from chock_shellparse import Cmd, commands, git_parts, is_powershell

GO = frozenset(("cd", "chdir", "set-location", "sl"))
PUSH = frozenset(("pushd", "push-location"))
BACK = frozenset(("popd", "pop-location"))
UNKNOWN = re.compile(r"[$`*?\[{]|^[-+]\d*$|^~[^/]")  # a target only the shell can name; `-` and `+1` too
QUOTED = re.compile(r"""'[^']*'|"(?:[^"\\]|\\.)*\"""", re.DOTALL)
GROUP = re.compile(r"""'[^']*'|"(?:[^"\\]|\\.)*"|\\.|[()]""", re.DOTALL)
UNSPLIT = re.compile(r"<<|\$\(|`|\(\(")
REDIRECT = re.compile(r"[0-9]*>&[0-9-]?|&>")
# The forms under which a `cd` written on the line may not move the commands after it.
OPEN = re.compile(
    r"\b(?:cd|chdir|pushd|popd)\b[^;&|\n]*\|(?!\|)|(?<!\|)\|\s*(?:cd|chdir|pushd|popd)\b"
    r"|\|\|(?!\s*(?:true|:|exit|return|echo)\b)|(?<!&)&(?!&)|[()`\\]"
    r"|(?<![\w./-])(?:if|then|else|elif|while|until|for|case|do|eval|trap|function|source)(?![\w./-])"
    r"|(?<![\w.-])(?:ba|z|da|k)?sh(?![\w.-])[^;&|\n]*\s-\w*c\b"
)


def groups(raw: str) -> list[str]:
    """The line cut at its subshells, `(` and `)` between the pieces; the whole line when a cut could lose a word."""
    if UNSPLIT.search(raw) or is_powershell(raw):
        return [raw]
    out, start, depth = [], 0, 0
    for match in GROUP.finditer(raw):
        mark, before = match.group(), raw[: match.start()].rstrip(" \t")
        if mark == "(" and (not before or before[-1] in ";&|\n("):
            depth += 1
        elif mark == ")" and depth:
            depth -= 1
        elif mark in "()":
            return [raw]
        else:
            continue
        out += [raw[start : match.start()], mark]
        start = match.end()
    return [raw] if depth else [*out, raw[start:]]


def join(folders: list[str], word: str) -> list[str]:
    """`word` read from each folder, symlinks followed as the kernel follows them."""
    there = os.path.expanduser(word)
    return [Path(os.path.realpath(os.path.join(folder, there))).as_posix() for folder in folders]


def either(first: list[str], second: list[str]) -> list[str]:
    return list(dict.fromkeys([*first, *second]))


class Shell:
    def __init__(self, start: str) -> None:
        self.start, self.folders, self.stack = start, [start], []

    def move(self, cmd: Cmd, *, sure: bool, chained: bool) -> None:
        """Follow one `cd`, `pushd` or `popd`; `sure` when the line shows the next command runs where it went."""
        words = [a for a in cmd.args if a in ("-", "--") or not a.startswith("-")]
        words = words[1:] if words[:1] == ["--"] else words
        there = None
        if cmd.name in BACK:
            there = self.stack.pop() if self.stack and not words else None
        else:
            word = words[0] if words else "" if cmd.name in PUSH else "~"
            if word and not UNKNOWN.search(word):
                there = join(self.folders, word)
                sure = sure and (chained or all(os.path.isdir(folder) for folder in there))
            if cmd.name in PUSH:
                self.stack.append(self.folders)
        if there is None:
            self.folders = either(self.folders, [self.start])
        else:
            self.folders = there if sure else either(self.folders, there)

    def git_folders(self, cmd: Cmd) -> list[str]:
        """Where one command's paths are read from: `git -C <dir>` moves it for that command alone."""
        folders = self.folders
        if cmd.name != "git":
            return folders
        sub = git_parts(cmd.args)[0]
        at = cmd.args.index(sub) if sub else len(cmd.args)
        for i, arg in enumerate(cmd.args[: at - 1]):
            if arg == "-C":
                word = cmd.args[i + 1]
                folders = either(folders, [self.start]) if UNKNOWN.search(word) else join(folders, word)
        return folders


def walk(raw: str, start: str) -> Iterator[tuple[Cmd, list[str]]]:
    """Every command of the line with the folders it may run in."""
    shell, saved = Shell(start), []
    for piece in groups(raw.replace("\\\n", " ")):
        if piece == "(":
            saved.append((shell.folders, list(shell.stack)))
            continue
        if piece == ")":
            shell.folders, shell.stack = saved.pop()
            continue
        bare = REDIRECT.sub(" ", QUOTED.sub("q", piece)).strip(" \t\n;")
        left_open = OPEN.search(bare) is not None
        anded, listed = "&&" in bare, re.search(r"[;\n]", bare) is not None
        first = re.match(r"(?:cd|chdir|pushd)\b", bare) is not None
        for index, cmd in enumerate(commands(piece)):
            yield cmd, shell.git_folders(cmd)
            if cmd.name in GO | PUSH | BACK:
                sure = not left_open and ((first and index == 0) or not (anded and listed))
                shell.move(cmd, sure=sure, chained=anded and not listed and "||" not in bare)
