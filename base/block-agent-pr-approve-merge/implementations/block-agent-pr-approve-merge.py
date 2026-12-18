#!/bin/sh
# fmt: off
"exec" "$(command -v python3 || command -v python)" "$0" "$@"
# fmt: on
# Refuse an agent approving or merging a pull request through gh; nothing an agent sets lifts it.
# Exit 1 blocks (the first line printed is the reason), exit 2 reports a guard fault, exit 0 allows.
# Friction, not a boundary: curl, scripts, aliases and outside variables are out of reach; the token's scope and the repo's rules are the control.

from __future__ import annotations

import os
import re
import shlex
import sys

FAULT: ImportError | None = None
try:
    from chock_shellparse import Cmd, abbreviates, commands, positionals
except ImportError as exc:  # a missing shared module is a fault, never a verdict; run() reports it
    FAULT = exc

BLOCK = 1
FAULTED = 2
SHORT = 2  # "-x" is two characters
GH_VALUES = frozenset({"-R", "--repo", "--hostname"})
API_VALUES = frozenset(
    {
        "-X",
        "--method",
        "-H",
        "--header",
        "-f",
        "--raw-field",
        "-F",
        "--field",
        "--input",
        "-q",
        "--jq",
        "-t",
        "--template",
        "--cache",
        "--hostname",
        "-p",
        "--preview",
    }
)
FIELD_FLAGS = frozenset({"-f", "--raw-field", "-F", "--field"})
MERGE_PATH = re.compile(r"/pulls/[^/\s?]+/merge/?(?:[?#]|$)", re.IGNORECASE)
REVIEW_PATH = re.compile(r"/pulls/[^/\s?]+/reviews(?:/[^/\s?]+/events)?/?(?:[?#]|$)", re.IGNORECASE)
APPROVE_FIELD = re.compile(r"^event=\s*approve$", re.IGNORECASE)
APPROVE_BODY = re.compile(r"""["']?event["']?\s*[:=]\s*["']?approve\b""", re.IGNORECASE)
GRAPHQL_MERGE = re.compile(r"\b(?:mergePullRequest|enablePullRequestAutoMerge)\b|\bmergeQueue\w*\b", re.IGNORECASE)
WHY = (
    "an agent does not approve or merge a pull request: {why}. A person reviews and merges. Leave the pull request "
    "open, say what is ready for review, and use `gh pr review --comment` or `gh pr view` to talk about it. This guard "
    "reads one command line and a curl call or a script walks past it; the real control is the token's scope and the "
    "repository's rules, which the developer sets."
)


def short_has(arg: str, letter: str, taking: str) -> bool:
    """Whether a short-option cluster such as `-ab` holds `letter` before an option that takes a value."""
    if not arg.startswith("-") or arg.startswith("--") or len(arg) < SHORT:
        return False
    for ch in arg[1:]:
        if ch == letter:
            return True
        if ch in taking:
            return False
    return False


def approves(args: list[str]) -> bool:
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("--") and abbreviates(arg.split("=", 1)[0], "--approve", len("--ap")):
            return True
        if short_has(arg, "a", "bFR"):
            return True
    return False


def judge_pr(args: list[str]) -> str | None:
    sub = positionals(args, GH_VALUES)[:2]
    if sub[:1] == ["merge"]:
        if any(a.startswith("--disable-auto") for a in args):
            return None
        return "`gh pr merge` merges it, or turns auto-merge on"
    if sub[:1] == ["review"] and approves(args):
        return "`gh pr review --approve` approves it"
    return None


def method_of(args: list[str]) -> str | None:
    """The HTTP method given with -X/--method, or None."""
    for at, arg in enumerate(args):
        if arg in ("-X", "--method") and at + 1 < len(args):
            return args[at + 1].upper()
        if arg.startswith("--method="):
            return arg.split("=", 1)[1].upper()
        if arg.startswith("-X") and len(arg) > SHORT:
            return arg[2:].upper()
    return None


def field_values(args: list[str]) -> list[str]:
    values = []
    for at, arg in enumerate(args):
        if arg in FIELD_FLAGS and at + 1 < len(args):
            values.append(args[at + 1])
        elif arg.startswith(("--field=", "--raw-field=")):
            values.append(arg.split("=", 1)[1])
        elif arg[:2] in ("-f", "-F") and len(arg) > SHORT and not arg.startswith("--"):
            values.append(arg[2:])
    return values


def judge_graphql(query: str) -> str | None:
    if GRAPHQL_MERGE.search(query):
        return "this GraphQL call merges a pull request or turns auto-merge on"
    if re.search(r"addPullRequestReview|submitPullRequestReview", query) and re.search(r"\bAPPROVE\b", query):
        return "this GraphQL call approves a pull request"
    return None


def judge_api(cmd: Cmd, raw: str) -> str | None:
    args = cmd.args
    ops = positionals(args, API_VALUES)
    if not ops:
        return None
    endpoint = ops[0]
    fields = field_values(args)
    method = method_of(args)
    body = " ".join(fields) + " " + cmd.doc + (" " + raw if "--input" in args else "")
    sends = method not in (None, "GET", "HEAD") or (method is None and (bool(fields) or "--input" in args))
    if endpoint == "graphql":
        return judge_graphql(" ".join(fields) + " " + cmd.doc)
    if MERGE_PATH.search(endpoint) and sends:
        return "this API call merges a pull request"
    approving = any(APPROVE_FIELD.match(v.strip()) for v in fields) or APPROVE_BODY.search(body)
    return "this API call submits an approving review" if REVIEW_PATH.search(endpoint) and sends and approving else None


def judge(cmd: Cmd, raw: str) -> str | None:
    """Why this command is refused, or None."""
    if cmd.name != "gh":
        return None
    top = positionals(cmd.args, GH_VALUES)
    if top[:1] == ["pr"]:
        at = cmd.args.index("pr")
        return judge_pr(cmd.args[at + 1 :])
    if top[:1] == ["api"]:
        at = cmd.args.index("api")
        return judge_api(Cmd(cmd.name, cmd.args[at + 1 :], cmd.env, cmd.writes, cmd.reads, cmd.doc), raw)
    return None


def check(raw: str) -> str | None:
    """The refusal message for a command line, or None."""
    for cmd in commands(f"{raw}\n:"):
        if why := judge(cmd, raw):
            return WHY.format(why=why)
    return None


def run(argv: list[str]) -> int:
    """Exit 1 blocks, 2 reports a guard fault (never a verdict), 0 allows."""
    if FAULT is not None:
        print(
            f"block-agent-pr-approve-merge: internal error ({type(FAULT).__name__}); command not checked",
            file=sys.stderr,
        )
        return FAULTED
    try:
        message = check(os.environ.get("CHOCK_RAW_COMMAND") or shlex.join(argv))
    except Exception as exc:  # noqa: BLE001 -- a guard fault must not look like a block
        print(
            f"block-agent-pr-approve-merge: internal error ({type(exc).__name__}); command not checked", file=sys.stderr
        )
        return FAULTED
    if message:
        print(f"BLOCKED: {message}", file=sys.stderr)
    return BLOCK if message else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
