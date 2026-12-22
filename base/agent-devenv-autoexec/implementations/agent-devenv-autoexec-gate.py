#!/usr/bin/env python3
"""Report what a write makes a developer tool run on open, entry, start or clone; the engine keeps what a change adds."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

# The rules ship beside this script. A missing or broken copy raises here, and the runner treats an
# exit it did not ask for as a refusal, never as an allow.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from devenv.comments import waived_lines
from devenv.core import BLOCK, RULES, Collector, OutOfTime, digest, start_budget
from devenv.declared import declared
from devenv.jsonwaiver import allowed, is_json
from devenv.loaders import declare
from devenv.paths import normalized
from devenv.scan import cross_references, judge_file, link_findings, raw_cr, symlinks, unread, untracked
from devenv.wiring import planted

ALLOW, REFUSE, UNDECIDED, ASK = 0, 1, 2, 3
ASK_TIER = "ask"
#: Where a person reviews what is committed or pushed; anywhere else a waiver counts only once committed.
HUMAN_EVENTS = frozenset({"commit", "push", "ci"})
AGENT_ENV = ("CHOCK_AGENT_COMMIT", "CLAUDECODE", "AI_AGENT")
FALSY = frozenset({"", "0", "false", "no", "off"})


def by_person(event: str) -> bool:
    agent = any(os.environ.get(name, "").strip().lower() not in FALSY for name in AGENT_ENV)
    return event in HUMAN_EVENTS and not agent


def committed(root: Path, path: str) -> str:
    try:
        proc = subprocess.run(  # noqa: S603 -- a fixed git argv; the path is an argument, never a shell word
            ["git", "show", f"HEAD:./{path}"],  # noqa: S607 -- git from PATH, as the runner's own
            cwd=root,
            capture_output=True,
            check=False,
        )
    except OSError:
        return ""
    return proc.stdout.decode("utf-8", "replace") if proc.returncode == 0 else ""


def findings(payload: dict) -> list[dict]:
    """Every finding in the write, keyed by rule, place and normalized value, never by line number."""
    event = str(payload.get("event", ""))
    root = Path(str(payload.get("repo_root") or "."))
    writes = {p: t for p, t in (payload.get("writes") or {}).items() if isinstance(t, str)}
    declare(declared(root))
    start_budget()
    collectors = {path: c for path, text in sorted(writes.items()) if (c := judge_file(path, text)) is not None}
    added = {**(untracked(root) if event == "tool_use" else {}), **{normalized(p): t for p, t in writes.items()}}
    baseline = bool(payload.get("baseline"))
    across(collectors, added, writes, None if baseline else root)
    if not baseline:
        extras = [link_findings(symlinks(root, event, writes)), raw_cr(root, event, writes)]
        for path, extra in [item for found in extras for item in found.items()]:
            collectors.setdefault(path, Collector(writes.get(path, ""))).found.extend(extra.found)
    person = by_person(event)
    found = []
    for path, c in sorted(collectors.items()):
        json_file = is_json(normalized(path))  # a JSON file waives by key, and only from its base
        waived = set() if json_file else waived_lines(c.text, None if person else committed(root, path))
        keys = set()
        for item in sorted(c.found, key=lambda f: (f.line, f.rule, f.detail)):
            if (item.line, item.rule) in waived:
                continue
            key = f"{item.rule}|{item.detail}"
            if json_file and item.severity == BLOCK:
                key = f"block|{key}"  # a key no waiver can name
            keys.add(key)
            message = f"[{RULES[item.rule][0]}/{item.rule}, {item.severity}] {item.message}"
            if json_file and item.severity != BLOCK:
                message += f" (waiver key: {json.dumps(item.detail)})"
            found.append(entry(path, key, rule=item.rule, line=item.line, message=message, severity=item.severity))
        if json_file and baseline:
            found += waivers(path, c.text, keys, None if person else committed(root, path))
    return found


def across(collectors: dict[str, Collector], added: dict, writes: dict, root: Path | None) -> None:
    """The checks between files, then the one ask for whatever was not all read. `root` is None in the
    baseline run: planted wiring is about this change alone, so the base text must not absolve it."""
    try:
        cross_references(collectors, added)
        if root is not None:
            planted(collectors, added, root)
    except OutOfTime:
        for path, c in collectors.items():
            unread(c, writes.get(path, ""))
    once(collectors)


def once(collectors: dict[str, Collector]) -> None:
    """Every file that was not all read becomes one ask, keyed by all of them."""
    stopped = []
    for path, c in sorted(collectors.items()):
        marks = [f for f in c.found if f.detail.startswith("out-of-time#")]
        if marks:
            c.found = [f for f in c.found if f not in marks]
            stopped.append((path, marks[0]))
    if stopped:
        whole = digest([(path, mark.detail) for path, mark in stopped])
        collectors[stopped[0][0]].found.append(stopped[0][1]._replace(detail=f"out-of-time#{whole}"))


def entry(path: str, key: str, *, rule: str, line: int, message: str, severity: str) -> dict:  # noqa: PLR0913 -- one finding
    """One finding as the engine reads it; with a `tier` on each, only the new ones decide the verdict."""
    return {
        "key": key,
        "path": path.replace("\\", "/"),
        "line": line,
        "rule": rule,
        "message": message,
        "severity": severity,
        "tier": severity,
    }


def waivers(path: str, base: str, present: set[str], head: str | None) -> list[dict]:
    """The base file's waivers, reported as findings it already holds, so the engine absolves one new copy of each.

    Only the engine's baseline run sees them, so a waiver added by the change itself never counts. An agent's
    (`head` given) must be committed too, or a first write could waive the second.
    """
    keyed = allowed(base) if head is None else allowed(base) & allowed(head)
    named = [(rule, f"{rule}|{value.removeprefix(rule + '|')}") for rule, value in sorted(keyed) if rule in RULES]
    return [
        entry(path, key, rule=rule, line=1, message="waived in the base", severity=ASK_TIER)
        for rule, key in named
        if key not in present
    ]


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        found = findings(payload)
    except Exception as exc:  # noqa: BLE001 -- anything unexpected is undecided, which the runner refuses
        print(f"agent-devenv-autoexec could not reach a decision ({type(exc).__name__}: {exc}).", file=sys.stderr)
        return UNDECIDED
    print(json.dumps({"findings": [{k: v for k, v in f.items() if k != "severity"} for f in found]}))
    found = [f for f in found if f["message"] != "waived in the base"]
    if not found:
        return ALLOW
    print("agent-devenv-autoexec: a write makes a developer tool run code or skip a check on its own:", file=sys.stderr)
    for item in found:
        print(f"  {item['path']}:{item['line']}: {item['message']}", file=sys.stderr)
    print(
        "Files that run on open, clone, install or shell entry are changed by people. Remove the hook, task, helper, "
        "override or setting, or ask a person to review it; a reviewed line may carry 'chock: allow <rule-id>' "
        'where the file has comments (in JSON, a top-level key "chock:allow": {"<rule-id>": ["<waiver key>"]}, '
        "which counts only for an ask and only once it is in the base), added by that person in their own commit.",
        file=sys.stderr,
    )
    return REFUSE if any(item["severity"] == BLOCK for item in found) else ASK


if __name__ == "__main__":
    sys.exit(main())
