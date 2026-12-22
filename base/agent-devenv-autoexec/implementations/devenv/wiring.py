"""chock's launcher is taken on trust only while the change touches nothing it names.

A change that adds or edits the entry script, the launcher, the index, an index member or a `--guard`/
`--gate` target is new wiring: it asks, and blocks when a named script fetches and runs something.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from devenv.core import ASK, BLOCK, Collector, exact
from devenv.paths import normalized
from devenv.risk import loader_text, shown

_NAMED = re.compile(r' --(multi|guard|gate|tool-call|record) "([^"]+)"')
_SCRIPT = re.compile(r" chock-hook (\S+)")
_LAUNCHER = ".chock/bin/launch.sh"
_GUARDED = re.compile(r"^(?:\.chock/(?:bin|compiled)/|\.agents/policies/[a-z0-9-]+/implementations/)")


def _members(index: str) -> list[str] | None:
    """The targets an index runs; None when it cannot be read as one."""
    try:
        return [normalized(member["argv"][1]) for member in json.loads(index)["members"]]
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return None


def _on_disk(root: Path, path: str) -> str:
    try:
        return (root / path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def _named(command: str, added: dict[str, str], root: Path) -> tuple[list[str], bool]:
    """Every file the line names, directly or through its index, and whether a written index is out of bounds."""
    script = _SCRIPT.search(command)
    paths = [_LAUNCHER, *([normalized(script.group(1))] if script else [])]
    found = _NAMED.search(command)
    if not found:
        return paths, False
    path = normalized(found.group(2))
    paths.append(path)
    if found.group(1) != "multi":
        return paths, False
    members = _members(added[path] if path in added else _on_disk(root, found.group(2)))
    stray = path in added and (members is None or any(not _GUARDED.match(m) or ".." in m.split("/") for m in members))
    return [*paths, *(members or [])], stray


def planted(collectors: dict[str, Collector], added: dict[str, str], root: Path) -> None:
    """Ask, or block, about a launcher line when this change also writes something the line runs."""
    for c in collectors.values():
        for rule, where, command, line in c.wired:
            names, stray = _named(command, added, root)
            changed = [name for name in names if name in added]
            if not (changed or stray):
                continue
            loads = any(loader_text(added[name]) for name in changed)
            what = changed[0] if changed else "an index"
            fault = "which fetches and runs code" if loads else "which this change writes"
            message = f"chock's launcher at {where} runs {what}, {fault}: {shown(command)}"
            c.add(rule, f"{where}=planted {exact(command)}", message, severity=BLOCK if loads else ASK, line=line)
