#!/bin/sh
# fmt: off
"exec" "$(command -v python3 || command -v python)" "$0" "$@"
# fmt: on
# Refuse `git commit` and `gh pr create|edit` whose message, PR title or PR body narrates the development process.
# Scans inline text (-m/--message, -b/--body, gh -t/--title, clusters like -am), a readable -F/--file/--body-file, and
# a heredoc on `-F -`. Best effort: a deny-list of phrasings about the request, deliberately narrow so a false block stays
# rare -- edit MARKERS to fit your team's vocabulary. The gh slice covers the CLI only.

import os
import re
import shlex
import sys
from pathlib import Path

from chock_shellparse import Cmd, commands, git_parts

# Pieces of the patterns. A match that begins with a condition ("error when user wants to export") is product behaviour.
_WHEN = r"(?P<when>\b(?:if|when|whenever|unless|whether|while|where|until|once|(?:confirm|check|verify|ensure)s?(?:\s+that)?)\s+)?"
_START = r"(?:^[^\w\n]*|[.;:!?,(]\s*|\b(?:because|as|since|so|and|but|that)\s+)"
_END = r"(?=\s*(?:$|[.,;:!)]))"
_ASKED = r"(?:request|ask|instructions?|feedback|wishes)\b"
_OURS = r"(?:conversation|chat|discussion)\b"

# Talk about the request or the conversation rather than the change: phrasings, never a product word alone. The session
# URL is the concrete leak this policy was hardened for: agent harnesses append a claude.ai/code/session link to PR
# bodies, publishing a private session identifier on a public repo forever. Case-insensitive, `^` and `$` per line.
MARKERS = (
    r"claude\.ai/code/session",
    r"docs/internal/",
    r"maintainer\s+(?:decision|asked)\b",
    r"\bas\s+agreed\s+with\b",
    # who asked
    _WHEN
    + r"(?P<hit>(?:\bthe\s+|"
    + _START
    + r")user\s+(?:(?:also|explicitly|specifically|then|has|had)\s+)?"
    + r"(?:asked|asks|requested|requests|said|says|wants|wanted)\b)",
    r"\b(?:user|you)\s+(?:asked|told|instructed|wants|wanted)\s+(?:me|us)\b",
    r"\bas\s+you\s+(?:asked|requested|suggested|wanted|said|instructed)\b",
    r"\bi\s+was\s+(?:asked|told|instructed)\s+to\b",
    r"\bas\s+requested(?:\s+by\s+(?:the\s+user|you)\b|" + _END + ")",
    r"\b(?:per|at|following|based\s+on|in\s+response\s+to|address(?:es|ing)?)\s+your\s+" + _ASKED,
    r"\b(?:per|at|follow|following|based\s+on|in\s+response\s+to|address(?:es|ing)?)\s+the\s+user's\s+" + _ASKED,
    r"(?P<hit>" + _START + r"the\s+user's\s+" + _ASKED + r")(?=\s*(?:$|[.,;:!)]|was\b))",
    r"\bper\s+(?:the\s+user\s+" + _ASKED + r"|user(?:'s)?\s+" + _ASKED + _END + ")",
    r"\bper\s+the\s+user's\s+(?:comments?|suggestions?|preference|decision|note|review|message|direction)\b",
    # the conversation itself
    r"\bas\s+we\s+discussed\b",
    r"\bas\s+discussed(?:\s+(?:earlier|with\s+(?:you|the\s+user))\b|" + _END + ")",
    r"\bper\s+(?:the|our|this)\s+" + _OURS,
    r"\b(?:from|during|after|following|based\s+on|in)\s+our\s+" + _OURS,
    r"\b(?:from|during|after|based\s+on)\s+(?:my|this)\s+conversation\b",
    r"(?P<hit>" + _START + r"this\s+conversation\s+(?:went|led|showed|started|covered|decided)\b)",
    r"(?P<hit>" + _START + r"in\s+this\s+(?:session|conversation)\b)",
    r"\b(?:made|done|did|fixed|changed|added|discussed|agreed|decided|requested|mentioned|installable|tested|verified)"
    r"\s+in\s+this\s+(?:session|conversation|chat)\b",
    r"\bin\s+this\s+session,?\s+(?:we|i)\b",
    r"\b(?:changes|work|fixes)\s+(?:from|in|of)\s+this\s+(?:session|conversation)\b",
    r"\bsee\s+our\s+(?:conversation|discussion)\b",
    r"^[^\w\n]*(?:session\s+summary\s*(?::|$)|chat\s+transcript\s*:)",
    r"\b(?:summary|recap)\s+of\s+(?:our|this)\s+(?:session|conversation|chat|discussion)\b",
    r"\b(?:see|per)\s+(?:the|our|this)\s+(?:chat\s+)?transcript\b",
    r"\bour\s+chat\s+transcript\b",
)
VALUE_FLAGS = ("-m", "--message", "-b", "--body")
FILE_FLAGS = ("-F", "--file", "--body-file")


def find_marker(text: str, markers: tuple[str, ...] = MARKERS) -> str | None:
    """The words in `text` that talk about the request or the conversation, or None."""
    text = text.replace("\u2019", "'")
    for pattern in markers:
        for match in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
            found = match.groupdict()
            if not found.get("when"):
                return " ".join((found.get("hit") or match.group()).lower().split()).strip(" .,;:!?()-*#>=")
    return None


def read_file(name: str, cmd: Cmd) -> str:
    """A message file's text; `-` is stdin, which is the heredoc fed to this command; unreadable is empty."""
    if name == "-":
        return cmd.doc
    try:
        return Path(name).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def message_text(cmd: Cmd, args: list[str]) -> str:
    """Every message, title or body the arguments carry, one per line, the way git and gh consume -m/-t/-b/-F."""
    found: list[str] = []
    items = iter(args)
    gh = cmd.name == "gh"  # `git commit -t` names a template file, not a title
    for arg in items:
        cluster = re.fullmatch(r"-[^-]*?[mb](.*)", arg, re.DOTALL)
        title = re.fullmatch(r"(?:--title=|-[dfwe]*t)(.*)", arg, re.DOTALL) if gh else None
        if gh and (arg == "--title" or title):
            found.append((title and title.group(1)) or next(items, ""))
        elif arg in VALUE_FLAGS:
            found.append(next(items, ""))
        elif arg in FILE_FLAGS:
            found.append(read_file(next(items, ""), cmd))
        elif arg.startswith(("--message=", "--body=")):
            found.append(arg.split("=", 1)[1])
        elif arg.startswith(("--file=", "--body-file=")):
            found.append(read_file(arg.split("=", 1)[1], cmd))
        elif arg.startswith("-F") and not arg.startswith("--"):
            found.append(read_file(arg[2:], cmd))
        elif cluster and not arg.startswith("--"):
            found.append(cluster.group(1) or next(items, ""))
    return "\n".join(found)


def publishes(cmd: Cmd) -> list[str] | None:
    """The arguments after `git commit` or `gh pr create|edit`, or None for any other command."""
    if cmd.name == "git":
        sub, _, rest = git_parts(cmd.args)
        return rest if sub == "commit" else None
    words = [arg for arg in cmd.args if not arg.startswith("-")]
    if cmd.name == "gh" and "pr" in words and words[words.index("pr") + 1 :][:1] in (["create"], ["edit"]):
        return cmd.args
    return None


def check(raw: str) -> str | None:
    """The refusal for a commit message, PR title or PR body that narrates, or None."""
    for cmd in commands(raw):
        args = publishes(cmd)
        if args is None:
            continue
        marker = find_marker(message_text(cmd, args))
        if marker is not None:
            return (
                f"commit message or PR text narrates the development process ('{marker}'). Describe the change "
                "itself; keep conversations, plans, session links and decision trails out of published history -- "
                "on a public repo every message is published forever. No waiver exists: a legitimate phrase needs a person "
                "to change MARKERS in implementations/protect-commit-privacy.py. Agent: ask the person; never edit "
                "MARKERS."
            )
    return None


def run(argv: list[str]) -> int:
    """Exit 1 blocks, 2 reports a guard fault (never a verdict), 0 allows."""
    try:
        reason = check(os.environ.get("CHOCK_RAW_COMMAND") or shlex.join(argv))
    except Exception as exc:  # noqa: BLE001 -- a guard fault must not look like a block
        print(f"protect-commit-privacy: internal error ({type(exc).__name__}); command not checked", file=sys.stderr)
        return 2
    if reason:
        print(f"BLOCKED: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
