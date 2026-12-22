"""The npm packages the repository itself declares, and the commands they ship, from its root manifest and locks."""

from __future__ import annotations

import json
import re
from pathlib import Path

#: A lock file past this is not read; its packages then count as undeclared.
_LOCK_MAX = 20_000_000
_YARN = re.compile(r"(?m)^\"?((?:@[\w.-]+/)?[\w.-]+)@")
_PNPM = re.compile(r"(?m)^  ['\"]?/?((?:@[\w.-]+/)?[\w.-]+)[@/]\d")


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8") if path.stat().st_size <= _LOCK_MAX else ""
    except (OSError, UnicodeDecodeError):
        return ""


def _object(text: str) -> dict:
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _table(document: dict, key: str) -> dict:
    value = document.get(key)
    return value if isinstance(value, dict) else {}


def declared(root: Path) -> set[str]:
    """Names in dependencies and devDependencies, packages a lock file holds, and their `bin` commands."""
    manifest = _object(_read(root / "package.json"))
    names = set(_table(manifest, "dependencies")) | set(_table(manifest, "devDependencies"))
    for path, package in _table(_object(_read(root / "package-lock.json")), "packages").items():
        _, found, name = path.rpartition("node_modules/")
        if found:
            names.add(name)
            commands = package.get("bin") if isinstance(package, dict) else None
            names.update(commands if isinstance(commands, dict) else [])
    names.update(_YARN.findall(_read(root / "yarn.lock")))
    names.update(_PNPM.findall(_read(root / "pnpm-lock.yaml")))
    return names
