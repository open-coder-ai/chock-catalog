"""chock's launcher is taken on trust only while the change does not plant what it runs.

A change that writes the index or target a launcher line names must leave it pointing into chock's own
folders or a policy's implementations, at files the change does not fill with a loader.
"""

from __future__ import annotations

import json
import re

from devenv.core import ASK, Collector, loader_text, norm, shown
from devenv.paths import normalized

_NAMED = re.compile(r' --(multi|guard|gate|tool-call|record) "([^"]+)"')
_GUARDED = re.compile(r"^(?:\.chock/(?:bin|compiled)/|\.agents/policies/[a-z0-9-]+/implementations/)")


def _loads(path: str, added: dict[str, str]) -> bool:
    return path in added and loader_text(added[path])


def _members_guarded(index: str, added: dict[str, str]) -> bool:
    try:
        targets = [normalized(member["argv"][1]) for member in json.loads(index)["members"]]
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return False
    return all(_GUARDED.match(t) and ".." not in t.split("/") and not _loads(t, added) for t in targets)


def planted(collectors: dict[str, Collector], added: dict[str, str]) -> None:
    """Ask about a launcher line whose own index or target this change writes with something else in it."""
    for c in collectors.values():
        for where, command, line in c.wired:
            found = _NAMED.search(command)
            path = normalized(found.group(2)) if found else ""
            if path not in added:
                continue
            safe = _members_guarded(added[path], added) if found.group(1) == "multi" else not _loads(path, added)
            if not safe:
                message = f"chock's launcher at {where} runs what this change writes into {path}: {shown(command)}"
                c.add("dev-claude-hooks", f"{where}=planted {norm(command)}", message, severity=ASK, line=line)
