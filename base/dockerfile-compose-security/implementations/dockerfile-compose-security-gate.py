#!/usr/bin/env python3
"""Report Dockerfile and compose findings in a write; the engine keeps only the ones a change adds."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path, PurePosixPath

# The rules ship beside this script. A missing or broken copy raises here, and the runner treats an
# exit it did not ask for as undecided (the gate's declared action), never as an allow.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from dkscan import dockerfile, dockerrules, stages
from dkscan.compose import compose_hits, dev_file
from dkscan.context import Repo, agent_commit
from dkscan.rules import DENY, RULES, Ctx, Hit

DOCKERFILE = re.compile(
    r"^(?:(?:docker|container)file(?:[._-][\w.-]+)?|[\w.-]+\.(?:docker|container)file)$", re.IGNORECASE
)
NOT_DOCKERFILE = re.compile(
    r"\.(?:md|rst|txt|py|json|ya?ml|sh|ignore|dockerignore|html|j2|tpl|bak|orig)$", re.IGNORECASE
)
COMPOSE = re.compile(r"^(?:docker-)?compose(?:[._-][\w.-]+)?\.ya?ml$", re.IGNORECASE)
WAIVER = re.compile(r"chock:\s*allow\s+([\w-]+)")
COMMENT = re.compile(r"^\s*#")
EXIT_BLOCK, EXIT_ASK, EXIT_WARN = 1, 3, 4
PERSON_EVENTS = frozenset({"commit", "push", "ci"})
UNREADABLE = "cm-unreadable"


def kind_of(path: str) -> str | None:
    name = PurePosixPath(path).name
    if COMPOSE.match(name):
        return "compose"
    if DOCKERFILE.match(name) and not NOT_DOCKERFILE.search(name):
        return "dockerfile"
    return None


def has_dockerignore(path: str, payload: dict, repo: Repo) -> bool:
    """A .dockerignore next to the Dockerfile, at the repository root, or named for the Dockerfile."""
    parent = PurePosixPath(path).parent
    names = {str(parent / ".dockerignore"), ".dockerignore", f"{path}.dockerignore"}
    if any(name.removeprefix("./") in payload.get("writes", {}) for name in names):
        return True
    return any((repo.root / name).is_file() for name in names)


def dockerfile_hits(path: str, instrs: list[dockerfile.Instr], payload: dict, repo: Repo) -> list[Hit]:
    ctx = Ctx(
        ignored=has_dockerignore(path, payload, repo),
        fetch_exec=repo.fetch_exec_pattern(path),
        pins_elsewhere=repo.pins_reads(),
        node_tls_elsewhere=repo.node_tls_reads(path),
    )
    scopes: dict[int, dict[str, str | None]] = {}
    hits = stages.walk(instrs, ctx, scopes)
    for instr in instrs:
        hits.extend(dockerrules.instruction_hits(instr, ctx, scopes.get(instr.line)))
    return hits


def marks_by_line(text: str, instrs: list[dockerfile.Instr] | None) -> dict[int, list[str]]:
    """Where a `chock: allow <rule>` may sit for a finding on each line: the line itself and the comment above it.

    In a Dockerfile (its parsed `instrs` given) that is every physical line of the instruction, plus the
    comment line directly above it.
    """
    lines = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    marks: dict[int, list[str]] = {}
    if instrs is not None:
        for instr in instrs:
            for number in instr.lines:
                marks[number] = [instr.above, *instr.raw]
        return marks
    for number, line in enumerate(lines, 1):
        above = lines[number - 2] if number > 1 and COMMENT.match(lines[number - 2]) else ""
        marks[number] = [line, above]
    return marks


def waivable(event: str, repo: Repo) -> bool:
    """A waiver counts where a person reviews (commit, push, ci), never for a commit the engine would mark as an agent's."""
    return event in PERSON_EVENTS and not (event == "commit" and agent_commit(repo.root))


def findings(payload: dict) -> list[dict]:
    """Every finding in the written Dockerfiles and compose files, keyed by rule, path and the normalized construct."""
    repo = Repo(Path(str(payload.get("repo_root") or ".")))
    waive = waivable(str(payload.get("event", "")), repo)
    found = []
    for path, text in sorted(payload.get("writes", {}).items()):
        norm = path.replace("\\", "/")
        kind = kind_of(norm)
        if kind is None or not isinstance(text, str):
            continue
        instrs = None
        if kind == "compose":
            hits = compose_hits(text, Ctx(pins_elsewhere=repo.pins_reads(), dev_file=dev_file(norm)))
        else:
            instrs = dockerfile.parse(text)
            hits = dockerfile_hits(norm, instrs, payload, repo)
        marks = marks_by_line(text, instrs) if waive else {}
        for hit in sorted(set(hits), key=lambda h: (h.line, h.rule, h.detail)):
            if any(hit.rule in WAIVER.findall(mark) for mark in marks.get(hit.line, ())):
                continue
            rule = RULES[hit.rule]
            tier = "warn" if hit.warn else "block" if rule.tier == DENY else "ask"
            item = {
                "tier": tier,
                "key": f"{hit.rule}|{' '.join(hit.detail.split())[:400]}",
                "path": norm,
                "line": hit.line,
                "rule": hit.rule,
                "message": f"{hit.rule} ({rule.cwe or 'no CWE'}; {rule.refs}): {hit.why}. Fix: {rule.fix}",
            }
            # An unreadable file hides whatever the change put in it, so a baseline that was already
            # unreadable never absolves it: the finding is new on every write of that file.
            if hit.rule == UNREADABLE and not payload.get("baseline"):
                item["new"] = True
            found.append(item)
    return found


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        print("dockerfile-compose-security: stdin is not the gate JSON", file=sys.stderr)
        return 2
    found = findings(payload)
    print(json.dumps({"findings": found}))
    if not found:
        return 0
    print(
        "dockerfile-compose-security: a Dockerfile or compose change weakens the container's isolation or supply chain:",
        file=sys.stderr,
    )
    for item in found:
        print(f"  {item['path']}:{item['line']}: {item['message']}", file=sys.stderr)
    print(
        "A person may keep a reviewed finding with '# chock: allow <rule-id>' on the line or the comment line above "
        "it, committing from their own shell; in the agent only a line already committed in HEAD counts.",
        file=sys.stderr,
    )
    tiers = {item["tier"] for item in found}
    return EXIT_BLOCK if "block" in tiers else EXIT_ASK if "ask" in tiers else EXIT_WARN


if __name__ == "__main__":
    sys.exit(main())
