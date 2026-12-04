#!/usr/bin/env python3
"""Ask about a commit whose trailer block carries a trailer the repo bans (exit 3); git passes the message file as argv[1]."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

CONFIG = Path(".chock") / "commit-trailers.json"
SCISSORS = "# ------------------------ >8 ------------------------"
ASK = 3  # the hook refuses an ask until a person sets CHOCK_ALLOW=block-commit-trailers
FAULT = 2
UNCHECKED = "block-commit-trailers: {why}; commit message not checked"


Rule = tuple[str, re.Pattern[str] | None]


def compile_rule(entry: dict[str, str]) -> Rule:
    """The (lowercased key, value pattern or None) of one list entry; a malformed entry raises."""
    key, pattern = entry["key"].strip().lower(), entry.get("value_regex")
    if not key:
        raise ValueError(key)
    return key, None if pattern is None else re.compile(pattern)


def banned_trailers(path: Path) -> tuple[list[Rule], str | None]:
    """The repo's rules and None, or no rules and what is wrong with the list; no file means no bans."""
    if not path.is_file():
        return [], None
    try:
        return [compile_rule(entry) for entry in json.loads(path.read_text(encoding="utf-8")).get("banned", [])], None
    except (OSError, ValueError, TypeError, KeyError, AttributeError, re.error) as exc:
        return [], f"{CONFIG} is unusable ({type(exc).__name__})"


def message_body(text: str) -> str:
    """The message git would keep: comment lines dropped, and a `commit --verbose` diff below the scissors line cut."""
    kept = []
    for line in text.splitlines():
        if line.startswith(SCISSORS):
            break
        if not line.startswith("#"):
            kept.append(line)
    return "\n".join(kept) + "\n"


def trailers(body: str) -> tuple[list[tuple[str, str]], str | None]:
    """(key, value) of each line in the final trailer block, as `git interpret-trailers --parse` reads it, and a fault or None."""
    try:
        proc = subprocess.run(
            ["git", "interpret-trailers", "--parse", "--no-divider"],  # noqa: S607
            input=body,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        return [], f"git is not runnable ({type(exc).__name__})"
    if proc.returncode != 0:
        return [], "`git interpret-trailers` failed"
    pairs = (line.partition(":") for line in proc.stdout.splitlines())
    return [(key.strip(), value.strip()) for key, sep, value in pairs if sep], None


def banned_hit(found: list[tuple[str, str]], rules: list[Rule]) -> tuple[str, str] | None:
    """The first trailer a rule bans, as (key, value), or None."""
    for key, value in found:
        for banned, pattern in rules:
            if key.lower() == banned and (pattern is None or pattern.search(value)):
                return key, value
    return None


def message_trailers(path: str) -> tuple[list[tuple[str, str]], str | None]:
    """The trailers of the message file git passed, and a fault or None."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], f"the message is unreadable ({type(exc).__name__})"
    return trailers(message_body(text))


def run(argv: list[str]) -> int:
    """Exit 3 asks (a person answers with CHOCK_ALLOW), 2 reports a fault in this check (the commit is refused), 0 lets it go."""
    rules, why = banned_trailers(CONFIG)
    found: list[tuple[str, str]] = []
    if len(argv) != 1:
        why = "git passes the message file as the one argument"
    elif rules and not why:
        found, why = message_trailers(argv[0])
    if why:
        print(UNCHECKED.format(why=why), file=sys.stderr)
        return FAULT
    hit = banned_hit(found, rules)
    if hit is None:
        return 0
    print(
        f"block-commit-trailers: this repo bans the trailer '{hit[0]}: {hit[1]}' ({CONFIG}). Remove that line from "
        "the commit message and commit again. To keep it, a person runs that one commit from their own shell with "
        "CHOCK_ALLOW=block-commit-trailers; an agent must ask the person and never sets it or edits the list.",
        file=sys.stderr,
    )
    return ASK


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
